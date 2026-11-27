import argparse
import csv
from datetime import datetime
from functools import partial
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import statistics
import subprocess
import time


def parse_result(path, expected_cc, duration):
    data = json.loads(path.read_text())
    if data.get('error'):
        raise RuntimeError(f'{path.name}: {data["error"]}')
    end = data['end']
    if end.get('sender_tcp_congestion') != expected_cc:
        raise RuntimeError(f'{path.name}: wrong or missing sender algorithm')
    if end['sum_sent']['seconds'] < duration - 1:
        raise RuntimeError(f'{path.name}: incomplete test duration')
    return dict(sender_mbps=end['sum_sent']['bits_per_second'] / 1e6,
                receiver_mbps=end['sum_received']['bits_per_second'] / 1e6,
                retransmits=end['sum_sent']['retransmits'])


def data_rtt(snapshot, algorithm):
    # Control and data sockets both appear in ss. Select the matching socket
    # with the most bytes sent; the small control exchange is excluded.
    candidates = []
    for line in snapshot.splitlines():
        if not re.search(r'\b' + re.escape(algorithm) + r'\b', line):
            continue
        sent = re.search(r'\bbytes_sent:(\d+)', line)
        rtt = re.search(r'\brtt:([0-9.]+)/', line)
        if sent and rtt and int(sent[1]) > 10000:
            candidates.append((int(sent[1]), float(rtt[1])))
    return max(candidates)[1] if candidates else None


def write_csv(path, rows):
    if rows:
        with path.open('w', newline='') as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--second', choices=['bbr', 'reno'], default='bbr')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run with sudo python3 -u exp5_transport.py')
    for command in ['iperf3', 'tc', 'ss', 'ovs-vsctl', 'ovs-appctl']:
        if shutil.which(command) is None:
            parser.error(f'Missing required command: {command}')
    # Refuse to collide with the manual testbed or any other existing bridge.
    bridges = subprocess.check_output(['ovs-vsctl', 'list-br'], text=True).strip()
    if bridges:
        parser.error('Existing OVS bridges found. Exit your Mininet CLI first. '
                     'Do not run this alongside another lab.')

    from mininet.net import Mininet
    from mininet.node import OVSSwitch
    from mininet.topo import SingleSwitchTopo
    from mininet.log import setLogLevel

    folder = Path('exp5_results_' + datetime.now().strftime('%Y%m%d_%H%M%S')).resolve()
    folder.mkdir(exist_ok=False)
    shutil.copy2(Path(__file__).resolve(), folder / 'script_used.py')
    transcript = (folder / 'commands_and_output.txt').open('w', buffering=1)
    raw = (folder / 'appendix2_raw.txt').open('w', buffering=1)
    servers, server_files = [], []
    net = None

    def record(text, display=False):
        transcript.write(text.rstrip() + '\n')
        if display:
            print(text, flush=True)

    def host_command(host, command):
        record(f'{host.name}> {command}')
        out, err, status = host.pexec(command)
        record(out + err)
        if status:
            raise RuntimeError(f'{host.name}: {command}\n{out}{err}')
        return out

    def system_command(command):
        record('$ ' + shlex.join(command))
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        record(result.stdout + result.stderr)
        return result.stdout

    try:
        record('Started: ' + datetime.now().astimezone().isoformat(), True)
        record('Results directory: ' + str(folder), True)
        for command in [['uname', '-r'], ['mn', '--version'], ['iperf3', '--version'],
                        ['ovs-vsctl', '--version']]:
            system_command(command)
        setLogLevel('warning')
        net = Mininet(topo=SingleSwitchTopo(k=2), controller=None,
                      switch=partial(OVSSwitch, failMode='standalone', datapath='kernel'))
        net.start()
        h1, h2, s1 = net.get('h1', 'h2', 's1')
        available = host_command(h1, 'sysctl -n net.ipv4.tcp_available_congestion_control').split()
        if 'cubic' not in available or args.second not in available:
            raise RuntimeError(f'Available algorithms: {available}. Load tcp_bbr in WSL '
                               'if present, or use --second reno for the permitted fallback.')
        record('TCP algorithms: ' + ' '.join(available), True)
        record(system_command(['ovs-appctl', 'dpif/show']), True)
        host_command(h1, 'ping -c 2 -W 2 10.0.0.2')
        for port in [5201, 5202]:
            handle = (folder / f'server_{port}.txt').open('w')
            server_files.append(handle)
            command = ['iperf3', '-s', '-p', str(port)]
            record('h2> ' + shlex.join(command))
            servers.append(h2.popen(command, stdout=handle, stderr=subprocess.STDOUT))
        time.sleep(0.5)
        if any(process.poll() is not None for process in servers):
            raise RuntimeError('An iperf3 server failed; see server logs.')
        host_command(h2, 'ss -ltnp')

        def shape(loss, limit):
            # Update shaping parameters. On this kernel, replace preserves counters;
            # use the saved after-minus-before values for per-test queue drops.
            host_command(s1, f'tc qdisc replace dev s1-eth2 root netem '
                         f'delay 100ms loss {loss}% rate 20mbit limit {limit}')
            time.sleep(0.3)

        def queue_snapshot(label, phase):
            out = host_command(s1, 'tc -s qdisc show dev s1-eth2')
            (folder / f'{label}_tc_{phase}.txt').write_text(out)
            raw.write(f'\n=== {label}: tc {phase} ===\n{out}\n')

        def run_flows(label, algorithms, duration, competition=False):
            queue_snapshot(label, 'before')
            processes, handles, paths = [], [], []
            rtts = {cc: [] for cc in algorithms}
            snapshot_path = folder / f'{label}_ss.txt'
            try:
                for index, cc in enumerate(algorithms):
                    name = f'{label}_{cc}' if competition else label
                    path = folder / f'{name}.json'
                    paths.append(path)
                    handle = path.open('w')
                    error_handle = (folder / f'{name}_stderr.txt').open('w')
                    handles.extend([handle, error_handle])
                    command = ['iperf3', '-c', '10.0.0.2', '-p', str(5201 + index),
                               '-t', str(duration), '-J']
                    # Matrix tests use h1's sysctl; competition explicitly selects
                    # a separate algorithm on each simultaneously active connection.
                    if competition:
                        command += ['-C', cc]
                    record('h1> ' + shlex.join(command) + ' > ' + path.name)
                    processes.append(h1.popen(command, stdout=handle, stderr=error_handle))
                started = time.monotonic()
                next_sample = started + 5
                with snapshot_path.open('w') as samples:
                    while any(process.poll() is None for process in processes):
                        now = time.monotonic()
                        if now - started > duration + 45:
                            raise RuntimeError(f'{label}: client timeout; partial output retained')
                        if now >= next_sample:
                            out = host_command(h1, 'ss -tin dst 10.0.0.2')
                            header = f'\n=== {label}: ss at {now - started:.1f} seconds ===\n'
                            samples.write(header + out)
                            raw.write(header + out)
                            for cc in algorithms:
                                value = data_rtt(out, cc)
                                if value is not None:
                                    rtts[cc].append(value)
                            next_sample += 5
                        time.sleep(0.2)
                for process in processes:
                    if process.returncode != 0:
                        raise RuntimeError(f'{label}: iperf3 failed; see JSON and stderr files')
            finally:
                for process in processes:
                    stop_process(process)
                for handle in handles:
                    handle.close()
            queue_snapshot(label, 'after')
            results = []
            for cc, path in zip(algorithms, paths):
                result = parse_result(path, cc, duration)
                samples = rtts[cc]
                result['rtt_sample_mean_ms'] = statistics.mean(samples) if samples else None
                result['rtt_samples'] = len(samples)
                results.append(result)
                raw.write(f'\n=== {path.name}: end ===\n' +
                          json.dumps(json.loads(path.read_text())['end'], indent=2) + '\n')
                if not samples:
                    record(f'WARNING: no data-socket RTT samples for {path.name}', True)
            return results

        losses = [0, 0.1, 0.5, 1, 2]
        algorithms = ['cubic', args.second]
        rows = []
        record('\nMATRIX: 30 trials; 30 seconds each. Extra loss choice: 0.5%.', True)
        for loss in losses:
            for cc in algorithms:
                for trial in range(1, 4):
                    label = f'{cc}_loss{loss:g}_r{trial}'
                    record(f'[{len(rows) + 1}/30] Starting {label}', True)
                    shape(loss, 1000)
                    selected = host_command(h1, f'sysctl -w net.ipv4.tcp_congestion_control={cc}')
                    record(selected.strip(), True)
                    if host_command(h1, 'sysctl -n net.ipv4.tcp_congestion_control').strip() != cc:
                        raise RuntimeError('Sending-host algorithm verification failed')
                    result = run_flows(label, [cc], 30)[0]
                    row = dict(algorithm=cc, loss_pct=loss, trial=trial, **result)
                    rows.append(row)
                    write_csv(folder / 'trials.csv', rows)
                    record('  sender %.3f Mbps | receiver %.3f Mbps | retransmits %d' %
                           (result['sender_mbps'], result['receiver_mbps'], result['retransmits']), True)
                    time.sleep(1)

        summary = []
        for loss in losses:
            for cc in algorithms:
                group = [row for row in rows if row['loss_pct'] == loss and row['algorithm'] == cc]
                recv = [row['receiver_mbps'] for row in group]
                rtt = [row['rtt_sample_mean_ms'] for row in group if row['rtt_sample_mean_ms'] is not None]
                summary.append(dict(algorithm=cc, loss_pct=loss, runs=len(group),
                                    sender_mean_mbps=statistics.mean(row['sender_mbps'] for row in group),
                                    receiver_mean_mbps=statistics.mean(recv),
                                    receiver_sd_mbps=statistics.stdev(recv),
                                    receiver_min_mbps=min(recv), receiver_max_mbps=max(recv),
                                    retransmits_mean=statistics.mean(row['retransmits'] for row in group),
                                    rtt_sample_mean_ms=statistics.mean(rtt) if rtt else None))
        write_csv(folder / 'summary.csv', summary)
        heading = '\nMATRIX SUMMARY (3 runs per row; spread = sample standard deviation)\n'
        heading += 'CC     Loss%  SendMean  RecvMean  RecvSD  RetrMean  RTTsample(ms)\n'
        lines = [heading]
        for row in summary:
            rtt = 'NA' if row['rtt_sample_mean_ms'] is None else f"{row['rtt_sample_mean_ms']:.3f}"
            lines.append(f"{row['algorithm']:<6} {row['loss_pct']:>5g}  {row['sender_mean_mbps']:>8.3f} "
                         f" {row['receiver_mean_mbps']:>8.3f} {row['receiver_sd_mbps']:>7.3f} "
                         f" {row['retransmits_mean']:>8.2f}  {rtt}")
        matrix_text = '\n'.join(lines)
        (folder / 'summary.txt').write_text(matrix_text + '\n')
        record(matrix_text, True)

        competition_rows = []
        for limit in [1000, 250]:
            label = f'competition_limit{limit}'
            record(f'\nCOMPETITION: limit {limit}, 0% loss, 60 seconds', True)
            shape(0, limit)
            results = run_flows(label, algorithms, 60, competition=True)
            x, y = [result['receiver_mbps'] for result in results]
            fairness = (x + y) ** 2 / (2 * (x * x + y * y)) if x * x + y * y else None
            for cc, result in zip(algorithms, results):
                competition_rows.append(dict(queue_limit_packets=limit, algorithm=cc,
                                             **result, jain_receiver=fairness))
                record('  %s: sender %.3f Mbps | receiver %.3f Mbps | retransmits %d' %
                       (cc, result['sender_mbps'], result['receiver_mbps'], result['retransmits']), True)
            record(f'  Jain index (receiver rates): {fairness}', True)
            write_csv(folder / 'competition.csv', competition_rows)
            time.sleep(1)
        record('\nALL TESTS COMPLETED. Saved: ' + str(folder), True)
        record('Matrix: summary.csv / summary.txt; competition: competition.csv; '
               'raw evidence: appendix2_raw.txt', True)
    finally:
        for server in servers:
            stop_process(server)
        for handle in server_files:
            handle.close()
        if net is not None:
            net.stop()
        raw.close()
        transcript.close()
        # Results should be editable by the student after a sudo invocation.
        if 'SUDO_UID' in os.environ and 'SUDO_GID' in os.environ:
            uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
            for path in [folder, *folder.iterdir()]:
                os.chown(path, uid, gid)


if __name__ == '__main__':
    main()
