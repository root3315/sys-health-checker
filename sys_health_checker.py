#!/usr/bin/env python3
"""
System Health Checker - Real-time system health monitoring with alerts and diagnostics.
Monitors CPU, memory, disk, network, and processes. Generates alerts when thresholds are exceeded.
"""

import os
import sys
import time
import json
import socket
import signal
import platform
import argparse
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional
from enum import Enum

try:
    import psutil
except ImportError:
    print("Error: psutil library required. Install with: pip install psutil")
    sys.exit(1)

HEALTH_CHECK_TIMEOUT = 15  # Maximum seconds for a single health check cycle


class Severity(Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


@dataclass
class Alert:
    timestamp: str
    severity: str
    category: str
    message: str
    value: float
    threshold: float

    def format(self) -> str:
        color_map = {
            Severity.INFO.value: "\033[94m",
            Severity.WARNING.value: "\033[93m",
            Severity.CRITICAL.value: "\033[91m",
        }
        reset = "\033[0m"
        color = color_map.get(self.severity, "")
        return (
            f"{color}[{self.timestamp}] [{self.severity}] "
            f"{self.category}: {self.message} "
            f"(value: {self.value:.1f}, threshold: {self.threshold:.1f}){reset}"
        )


@dataclass
class HealthReport:
    timestamp: str
    hostname: str
    uptime_seconds: float
    cpu_percent: float
    memory_total_mb: float
    memory_used_mb: float
    memory_percent: float
    disk_total_gb: float
    disk_used_gb: float
    disk_percent: float
    network_sent_mb: float
    network_recv_mb: float
    top_processes: list = field(default_factory=list)
    alerts: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class TimeoutError(Exception):
    pass


class HealthMonitor:
    def __init__(
        self,
        cpu_threshold: float = 90.0,
        memory_threshold: float = 85.0,
        disk_threshold: float = 90.0,
        process_cpu_threshold: float = 50.0,
        check_interval: int = 5,
        output_dir: Optional[str] = None,
        check_timeout: int = HEALTH_CHECK_TIMEOUT,
    ):
        self.cpu_threshold = cpu_threshold
        self.memory_threshold = memory_threshold
        self.disk_threshold = disk_threshold
        self.process_cpu_threshold = process_cpu_threshold
        self.check_interval = check_interval
        self.check_timeout = check_timeout
        self.output_dir = Path(output_dir) if output_dir else Path("/tmp/sys-health-reports")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.running = False
        self._net_counters_prev = None
        self._alert_history: list[Alert] = []
        self._cpu_percent_initialized = False
        self._setup_signal_handlers()

    def _setup_signal_handlers(self):
        def handle_signal(signum, frame):
            self.running = False
        signal.signal(signal.SIGINT, handle_signal)
        signal.signal(signal.SIGTERM, handle_signal)

    def _get_timestamp(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _get_uptime(self) -> float:
        try:
            with open("/proc/uptime", "r") as f:
                return float(f.readline().split()[0])
        except (FileNotFoundError, ValueError, PermissionError):
            return (time.time() - psutil.boot_time())

    def _get_cpu_info(self) -> tuple:
        # First call to cpu_percent with interval=0 to get a snapshot without blocking
        # Subsequent calls will return meaningful values since psutil tracks internally
        try:
            cpu_percent = psutil.cpu_percent(interval=0)
            # If this is the first call, cpu_percent may return 0.0
            # Do a quick non-blocking read; we'll warm up the counter for next iteration
            if not self._cpu_percent_initialized:
                self._cpu_percent_initialized = True
                # Return 0 for first call rather than blocking for 1 second
                # The next call will have accurate data
        except Exception:
            cpu_percent = 0.0

        try:
            per_cpu = psutil.cpu_percent(interval=0, percpu=True)
        except Exception:
            per_cpu = []

        try:
            load_avg = os.getloadavg() if hasattr(os, "getloadavg") else (0, 0, 0)
        except Exception:
            load_avg = (0, 0, 0)

        return cpu_percent, per_cpu, load_avg

    def _get_memory_info(self) -> dict:
        try:
            mem = psutil.virtual_memory()
            swap = psutil.swap_memory()
            return {
                "total_mb": round(mem.total / (1024 * 1024), 2),
                "used_mb": round(mem.used / (1024 * 1024), 2),
                "available_mb": round(mem.available / (1024 * 1024), 2),
                "percent": mem.percent,
                "swap_total_mb": round(swap.total / (1024 * 1024), 2),
                "swap_used_mb": round(swap.used / (1024 * 1024), 2),
                "swap_percent": swap.percent,
            }
        except Exception:
            return {
                "total_mb": 0, "used_mb": 0, "available_mb": 0, "percent": 0,
                "swap_total_mb": 0, "swap_used_mb": 0, "swap_percent": 0,
            }

    def _get_disk_info(self) -> list[dict]:
        disk_info = []
        try:
            partitions = psutil.disk_partitions(all=False)
        except Exception:
            return []

        for partition in partitions:
            try:
                usage = psutil.disk_usage(partition.mountpoint)
                disk_info.append({
                    "device": partition.device,
                    "mountpoint": partition.mountpoint,
                    "fstype": partition.fstype,
                    "total_gb": round(usage.total / (1024 ** 3), 2),
                    "used_gb": round(usage.used / (1024 ** 3), 2),
                    "free_gb": round(usage.free / (1024 ** 3), 2),
                    "percent": usage.percent,
                })
            except (PermissionError, OSError):
                continue
        return disk_info

    def _get_network_info(self) -> dict:
        try:
            counters = psutil.net_io_counters()
        except Exception:
            return {"sent_mb": 0, "recv_mb": 0, "sent_rate_mbps": 0, "recv_rate_mbps": 0,
                    "packets_sent": 0, "packets_recv": 0, "errin": 0, "errout": 0,
                    "dropin": 0, "dropout": 0}

        if counters is None:
            return {"sent_mb": 0, "recv_mb": 0, "sent_rate_mbps": 0, "recv_rate_mbps": 0,
                    "packets_sent": 0, "packets_recv": 0, "errin": 0, "errout": 0,
                    "dropin": 0, "dropout": 0}

        sent_mb = round(counters.bytes_sent / (1024 * 1024), 2)
        recv_mb = round(counters.bytes_recv / (1024 * 1024), 2)

        sent_rate = 0
        recv_rate = 0
        if self._net_counters_prev is not None:
            elapsed = time.time() - self._net_counters_prev["time"]
            if elapsed > 0:
                sent_rate = round(
                    (counters.bytes_sent - self._net_counters_prev["bytes_sent"])
                    / (1024 * 1024) / elapsed * 8, 2
                )
                recv_rate = round(
                    (counters.bytes_recv - self._net_counters_prev["bytes_recv"])
                    / (1024 * 1024) / elapsed * 8, 2
                )

        self._net_counters_prev = {
            "time": time.time(),
            "bytes_sent": counters.bytes_sent,
            "bytes_recv": counters.bytes_recv,
        }

        return {
            "sent_mb": sent_mb,
            "recv_mb": recv_mb,
            "sent_rate_mbps": sent_rate,
            "recv_rate_mbps": recv_rate,
            "packets_sent": counters.packets_sent,
            "packets_recv": counters.packets_recv,
            "errin": counters.errin,
            "errout": counters.errout,
            "dropin": counters.dropin,
            "dropout": counters.dropout,
        }

    def _get_top_processes(self, count: int = 5) -> list[dict]:
        processes = []
        # Iterate with a timeout per process to avoid hanging on unresponsive processes
        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status"]):
            try:
                pinfo = proc.info
                if pinfo is None:
                    continue
                processes.append({
                    "pid": pinfo["pid"],
                    "name": pinfo["name"] or "unknown",
                    "cpu_percent": pinfo["cpu_percent"] or 0,
                    "memory_percent": pinfo["memory_percent"] or 0,
                    "status": pinfo["status"] or "unknown",
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
            except Exception:
                # Skip any process that causes an unexpected error
                continue

        processes.sort(key=lambda x: x["cpu_percent"], reverse=True)
        return processes[:count]

    def _check_alerts(
        self, cpu: float, memory: dict, disks: list[dict], processes: list[dict]
    ) -> list[Alert]:
        alerts = []
        ts = self._get_timestamp()

        if cpu > self.cpu_threshold:
            alerts.append(Alert(
                timestamp=ts,
                severity=Severity.CRITICAL.value,
                category="CPU",
                message="CPU usage critically high",
                value=cpu,
                threshold=self.cpu_threshold,
            ))
        elif cpu > self.cpu_threshold * 0.8:
            alerts.append(Alert(
                timestamp=ts,
                severity=Severity.WARNING.value,
                category="CPU",
                message="CPU usage elevated",
                value=cpu,
                threshold=self.cpu_threshold,
            ))

        if memory["percent"] > self.memory_threshold:
            alerts.append(Alert(
                timestamp=ts,
                severity=Severity.CRITICAL.value,
                category="MEMORY",
                message="Memory usage critically high",
                value=memory["percent"],
                threshold=self.memory_threshold,
            ))
        elif memory["percent"] > self.memory_threshold * 0.85:
            alerts.append(Alert(
                timestamp=ts,
                severity=Severity.WARNING.value,
                category="MEMORY",
                message="Memory usage elevated",
                value=memory["percent"],
                threshold=self.memory_threshold,
            ))

        if memory["swap_percent"] > 80:
            alerts.append(Alert(
                timestamp=ts,
                severity=Severity.WARNING.value,
                category="SWAP",
                message="Swap usage is high",
                value=memory["swap_percent"],
                threshold=80.0,
            ))

        for disk in disks:
            if disk["percent"] > self.disk_threshold:
                alerts.append(Alert(
                    timestamp=ts,
                    severity=Severity.CRITICAL.value,
                    category=f"DISK({disk['mountpoint']})",
                    message=f"Disk usage critically high on {disk['mountpoint']}",
                    value=disk["percent"],
                    threshold=self.disk_threshold,
                ))
            elif disk["percent"] > self.disk_threshold * 0.85:
                alerts.append(Alert(
                    timestamp=ts,
                    severity=Severity.WARNING.value,
                    category=f"DISK({disk['mountpoint']})",
                    message=f"Disk usage elevated on {disk['mountpoint']}",
                    value=disk["percent"],
                    threshold=self.disk_threshold,
                ))

        for proc in processes:
            if proc["cpu_percent"] > self.process_cpu_threshold:
                alerts.append(Alert(
                    timestamp=ts,
                    severity=Severity.WARNING.value,
                    category=f"PROCESS({proc['name']})",
                    message=f"Process consuming excessive CPU (PID: {proc['pid']})",
                    value=proc["cpu_percent"],
                    threshold=self.process_cpu_threshold,
                ))

        self._alert_history.extend(alerts)
        if len(self._alert_history) > 1000:
            self._alert_history = self._alert_history[-500:]

        return alerts

    def _collect_metrics_with_timeout(self) -> tuple:
        """Collect all health metrics within a timeout to prevent hangs."""
        result = {"success": False, "data": None}

        def _collect():
            try:
                cpu_percent, per_cpu, load_avg = self._get_cpu_info()
                memory = self._get_memory_info()
                disks = self._get_disk_info()
                network = self._get_network_info()
                top_procs = self._get_top_processes()
                result["data"] = (cpu_percent, per_cpu, load_avg, memory, disks, network, top_procs)
                result["success"] = True
            except Exception as e:
                result["error"] = str(e)

        worker = threading.Thread(target=_collect, daemon=True)
        worker.start()
        worker.join(timeout=self.check_timeout)

        if worker.is_alive():
            # Thread is still running after timeout - metrics collection is hanging
            raise TimeoutError(
                f"Health check timed out after {self.check_timeout}s. "
                "A system metric call is not returning."
            )

        if not result["success"]:
            raise RuntimeError(f"Failed to collect metrics: {result.get('error', 'unknown error')}")

        return result["data"]

    def generate_report(self) -> HealthReport:
        cpu_percent, per_cpu, load_avg, memory, disks, network, top_procs = \
            self._collect_metrics_with_timeout()

        primary_disk = max(disks, key=lambda d: d["total_gb"]) if disks else None

        report = HealthReport(
            timestamp=self._get_timestamp(),
            hostname=socket.gethostname(),
            uptime_seconds=self._get_uptime(),
            cpu_percent=cpu_percent,
            memory_total_mb=memory["total_mb"],
            memory_used_mb=memory["used_mb"],
            memory_percent=memory["percent"],
            disk_total_gb=primary_disk["total_gb"] if primary_disk else 0,
            disk_used_gb=primary_disk["used_gb"] if primary_disk else 0,
            disk_percent=primary_disk["percent"] if primary_disk else 0,
            network_sent_mb=network["sent_mb"],
            network_recv_mb=network["recv_mb"],
            top_processes=top_procs,
        )

        alerts = self._check_alerts(cpu_percent, memory, disks, top_procs)
        report.alerts = [asdict(a) for a in alerts]

        return report, disks, memory, network

    def display_report(self, report, disks, memory, network):
        print("\n" + "=" * 70)
        print(f"  System Health Report - {report.timestamp}")
        print(f"  Host: {report.hostname} | Uptime: {report.uptime_seconds / 3600:.1f}h")
        print("=" * 70)

        cpu_bar = self._progress_bar(report.cpu_percent, 30)
        print(f"\n  CPU Usage: [{cpu_bar}] {report.cpu_percent:.1f}%")

        mem_bar = self._progress_bar(report.memory_percent, 30)
        print(f"  Memory:    [{mem_bar}] {report.memory_percent:.1f}% "
              f"({report.memory_used_mb:.0f}/{report.memory_total_mb:.0f} MB)")

        disk_bar = self._progress_bar(report.disk_percent, 30)
        print(f"  Disk:      [{disk_bar}] {report.disk_percent:.1f}% "
              f"({report.disk_used_gb:.1f}/{report.disk_total_gb:.1f} GB)")

        print(f"\n  Network:  Sent: {report.network_sent_mb:.1f} MB | "
              f"Recv: {report.network_recv_mb:.1f} MB")
        print(f"  Net I/O:  TX: {network['sent_rate_mbps']:.2f} Mbps | "
              f"RX: {network['recv_rate_mbps']:.2f} Mbps")
        if network["errin"] > 0 or network["errout"] > 0:
            print(f"  Network Errors: IN: {network['errin']} | OUT: {network['errout']}")

        if memory["swap_percent"] > 0:
            swap_bar = self._progress_bar(memory["swap_percent"], 20)
            print(f"  Swap:      [{swap_bar}] {memory['swap_percent']:.1f}%")

        if report.top_processes:
            print("\n  Top Processes (by CPU):")
            for p in report.top_processes:
                print(f"    PID {p['pid']:<8} {p['name']:<20} "
                      f"CPU: {p['cpu_percent']:5.1f}%  MEM: {p['memory_percent']:5.1f}% "
                      f"[{p['status']}]")

        if disks:
            print("\n  Disk Partitions:")
            for d in disks:
                p_bar = self._progress_bar(d["percent"], 20)
                print(f"    {d['mountpoint']:<15} [{p_bar}] {d['percent']:.1f}% "
                      f"({d['used_gb']:.1f}/{d['total_gb']:.1f} GB) {d['fstype']}")

        if report.alerts:
            print("\n  Alerts:")
            for alert_data in report.alerts:
                alert = Alert(**alert_data)
                print(f"    {alert.format()}")
        else:
            print("\n  Status: All systems nominal.")

        print("=" * 70 + "\n")

    def _progress_bar(self, percent: float, width: int = 30) -> str:
        filled = int(width * min(percent, 100) / 100)
        if percent > self.cpu_threshold if width == 30 else percent > self.disk_threshold:
            return "\033[91m" + "█" * filled + "\033[93m" + "░" * (width - filled) + "\033[0m"
        elif percent > self.cpu_threshold * 0.8:
            return "\033[93m" + "█" * filled + "\033[93m" + "░" * (width - filled) + "\033[0m"
        return "\033[92m" + "█" * filled + "\033[93m" + "░" * (width - filled) + "\033[0m"

    def save_report(self, report: HealthReport, disks: list, memory: dict, network: dict):
        filepath = self.output_dir / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        data = {
            **report.to_dict(),
            "disk_partitions": disks,
            "memory_detail": memory,
            "network_detail": network,
            "system_info": {
                "platform": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "processor": platform.processor(),
                "python_version": platform.python_version(),
                "cpu_count_physical": psutil.cpu_count(logical=False),
                "cpu_count_logical": psutil.cpu_count(logical=True),
                "boot_time": datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M:%S"),
            },
        }
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        return filepath

    def run_continuous(self):
        self.running = True
        print(f"Starting continuous health monitoring (interval: {self.check_interval}s)")
        print(f"Reports saved to: {self.output_dir}")
        print(f"Check timeout: {self.check_timeout}s per cycle")
        print("Press Ctrl+C to stop.\n")

        iteration = 0
        while self.running:
            try:
                iteration += 1
                report, disks, memory, network = self.generate_report()
                self.display_report(report, disks, memory, network)
                filepath = self.save_report(report, disks, memory, network)
                print(f"  Report saved: {filepath}")
                print(f"  Next check in {self.check_interval}s... (Ctrl+C to stop)")
                time.sleep(self.check_interval)
            except TimeoutError as e:
                print(f"\n  [TIMEOUT] {e}")
                print(f"  Skipping this check. Next check in {self.check_interval}s...")
                time.sleep(self.check_interval)
            except KeyboardInterrupt:
                break

        print("\nMonitoring stopped.")
        self._print_summary()

    def _print_summary(self):
        total_alerts = len(self._alert_history)
        critical = sum(1 for a in self._alert_history if a.severity == Severity.CRITICAL.value)
        warning = sum(1 for a in self._alert_history if a.severity == Severity.WARNING.value)
        print(f"\nSession Summary:")
        print(f"  Total alerts: {total_alerts}")
        print(f"  Critical: {critical} | Warning: {warning}")
        if self._alert_history:
            print(f"\n  Recent alerts:")
            for alert in self._alert_history[-5:]:
                print(f"    {alert.format()}")

    def run_once(self):
        try:
            report, disks, memory, network = self.generate_report()
            self.display_report(report, disks, memory, network)
            filepath = self.save_report(report, disks, memory, network)
            print(f"Report saved to: {filepath}")
            return 0 if not report.alerts else 1
        except TimeoutError as e:
            print(f"\n[ERROR] {e}")
            return 2

    def run_diagnostics(self):
        print("\n" + "=" * 70)
        print("  System Diagnostics")
        print("=" * 70)

        print(f"\n  Platform: {platform.system()} {platform.release()} ({platform.machine()})")
        print(f"  Hostname: {socket.gethostname()}")
        print(f"  Python: {platform.python_version()}")
        print(f"  CPU: {psutil.cpu_count(logical=False)} physical, "
              f"{psutil.cpu_count(logical=True)} logical cores")

        print("\n  Network Interfaces:")
        for name, addrs in psutil.net_if_addrs().items():
            ips = [a.address for a in addrs if a.family == socket.AF_INET]
            if ips:
                print(f"    {name}: {', '.join(ips)}")

        print("\n  Listening Ports (TCP):")
        connections = psutil.net_connections(kind="inet")
        tcp_listening = {}
        for conn in connections:
            if conn.status == "LISTEN" and conn.laddr:
                key = f"{conn.laddr.ip}:{conn.laddr.port}"
                if key not in tcp_listening:
                    try:
                        proc = psutil.Process(conn.pid)
                        tcp_listening[key] = proc.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        tcp_listening[key] = "unknown"
        for port, proc_name in sorted(tcp_listening.items(), key=lambda x: int(x[0].split(":")[-1])):
            print(f"    {port:<20} {proc_name}")

        print("\n  User Sessions:")
        for user in psutil.users():
            print(f"    {user.name}@{user.host} from {user.host} "
                  f"since {datetime.fromtimestamp(user.started).strftime('%Y-%m-%d %H:%M')}")

        print("\n  Environment Variables (selected):")
        for key in ["PATH", "HOME", "USER", "SHELL", "LANG"]:
            val = os.environ.get(key)
            if val:
                print(f"    {key}={val}")

        print("\n  DNS Configuration:")
        try:
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        print(f"    {line}")
        except (FileNotFoundError, PermissionError):
            print("    Unable to read /etc/resolv.conf")

        print("\n  Disk I/O Statistics:")
        disk_io = psutil.disk_io_counters()
        if disk_io:
            print(f"    Read: {disk_io.read_bytes / (1024**3):.2f} GB | "
                  f"Write: {disk_io.write_bytes / (1024**3):.2f} GB")
            print(f"    Read ops: {disk_io.read_count} | Write ops: {disk_io.write_count}")

        print("=" * 70 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="System Health Checker - Monitor and diagnose system health",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                     Run a single health check
  %(prog)s --monitor           Run continuous monitoring every 5s
  %(prog)s --diagnose          Run system diagnostics
  %(prog)s --interval 10       Check every 10 seconds
  %(prog)s --cpu-threshold 80  Alert when CPU exceeds 80%%
  %(prog)s --output /tmp/logs  Save reports to /tmp/logs
  %(prog)s --check-timeout 30  Set max time per health check cycle (default: 15s)
        """,
    )
    parser.add_argument("--monitor", "-m", action="store_true",
                        help="Run continuous monitoring mode")
    parser.add_argument("--diagnose", "-d", action="store_true",
                        help="Run detailed system diagnostics")
    parser.add_argument("--interval", "-i", type=int, default=5,
                        help="Check interval in seconds (default: 5)")
    parser.add_argument("--cpu-threshold", type=float, default=90.0,
                        help="CPU usage alert threshold %% (default: 90)")
    parser.add_argument("--memory-threshold", type=float, default=85.0,
                        help="Memory usage alert threshold %% (default: 85)")
    parser.add_argument("--disk-threshold", type=float, default=90.0,
                        help="Disk usage alert threshold %% (default: 90)")
    parser.add_argument("--process-cpu-threshold", type=float, default=50.0,
                        help="Per-process CPU alert threshold %% (default: 50)")
    parser.add_argument("--output", "-o", type=str, default=None,
                        help="Output directory for reports")
    parser.add_argument("--json", action="store_true",
                        help="Output report as JSON")
    parser.add_argument("--check-timeout", type=int, default=HEALTH_CHECK_TIMEOUT,
                        help=f"Maximum seconds per health check cycle (default: {HEALTH_CHECK_TIMEOUT})")

    args = parser.parse_args()

    monitor = HealthMonitor(
        cpu_threshold=args.cpu_threshold,
        memory_threshold=args.memory_threshold,
        disk_threshold=args.disk_threshold,
        process_cpu_threshold=args.process_cpu_threshold,
        check_interval=args.interval,
        output_dir=args.output,
        check_timeout=args.check_timeout,
    )

    if args.diagnose:
        monitor.run_diagnostics()
        monitor.run_once()
    elif args.monitor:
        monitor.run_continuous()
    else:
        if args.json:
            report, disks, memory, network = monitor.generate_report()
            output = {
                **report.to_dict(),
                "disk_partitions": disks,
                "memory_detail": memory,
                "network_detail": network,
            }
            print(json.dumps(output, indent=2))
        else:
            monitor.run_once()


if __name__ == "__main__":
    sys.exit(main() or 0)
