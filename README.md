# Sys Health Checker

System health monitoring tool with real-time alerts, visual diagnostics, and configurable thresholds. Monitors CPU, memory, disk, network, and processes on Linux systems.

## Features

- **CPU Monitoring** — Overall and per-core utilization with load averages
- **Memory Tracking** — Physical and swap usage with utilization percentages
- **Disk Analysis** — Per-partition usage, filesystem type, and capacity alerts
- **Network I/O** — Real-time throughput rates and error/drop counters
- **Process Monitoring** — Top resource-consuming processes with alerting
- **Visual Progress Bars** — Color-coded terminal output (green/yellow/red)
- **Configurable Thresholds** — Set custom alert levels for each metric
- **JSON Reports** — Machine-readable output for integration with monitoring pipelines
- **Continuous Monitoring** — Run as a background check with configurable intervals
- **System Diagnostics** — Detailed network, DNS, disk I/O, and session information

## Requirements

- Python 3.8+
- Linux-based operating system
- `psutil` library

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Single Health Check

Run a one-time system health assessment:

```bash
python sys_health_checker.py
```

### Continuous Monitoring

Run ongoing health checks at a configurable interval:

```bash
python sys_health_checker.py --monitor --interval 10
```

Press `Ctrl+C` to stop. A session summary with alert counts is printed on exit.

### System Diagnostics

Get a detailed system overview including network interfaces, listening ports, DNS configuration, and disk I/O statistics:

```bash
python sys_health_checker.py --diagnose
```

### JSON Output

Output the health report as JSON for piping to other tools or logging systems:

```bash
python sys_health_checker.py --json > health_report.json
```

### Custom Thresholds

Override the default alert thresholds:

```bash
python sys_health_checker.py \
  --cpu-threshold 80 \
  --memory-threshold 75 \
  --disk-threshold 85 \
  --process-cpu-threshold 40
```

### Custom Report Directory

Change where JSON reports are saved:

```bash
python sys_health_checker.py --monitor --output /var/log/health-reports
```

## Alert Levels

| Level | Color | Description |
|-------|-------|-------------|
| INFO | Blue | Informational, no threshold exceeded |
| WARNING | Yellow | Metric approaching critical threshold (80-85% of limit) |
| CRITICAL | Red | Metric has exceeded the configured threshold |

## Command-Line Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--monitor` | `-m` | Run continuous monitoring mode | Off |
| `--diagnose` | `-d` | Run detailed system diagnostics | Off |
| `--interval` | `-i` | Seconds between checks in monitor mode | `5` |
| `--cpu-threshold` | | CPU alert threshold % | `90.0` |
| `--memory-threshold` | | Memory alert threshold % | `85.0` |
| `--disk-threshold` | | Disk alert threshold % | `90.0` |
| `--process-cpu-threshold` | | Per-process CPU alert % | `50.0` |
| `--output` | `-o` | Directory for saved reports | `/tmp/sys-health-reports` |
| `--json` | | Output report as JSON | Off |

## Report Files

JSON reports are saved to the output directory (default: `/tmp/sys-health-reports/`) with filenames like `report_20260414_103000.json`. Each report contains:

- Timestamp and hostname
- CPU, memory, disk, and network metrics
- Top 5 processes by CPU usage
- Active alerts with severity and values
- Full disk partition details
- Swap and network I/O statistics
- System platform information

## Exit Codes

| Code | Meaning |
|------|--------|
| `0` | Health check passed, no alerts |
| `1` | One or more alerts were triggered |

## License

MIT
