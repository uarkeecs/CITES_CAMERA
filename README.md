
This tool performs the Greedy Walk with Acute Backoff Algorithm with a Vulnerability Reachability
graph and evaluates the physical impact of each attack path by co-simulating
the IEEE 123-bus distribution feeder in OpenDSS. Impact is measured as a
voltage-variance metric aggregated across bus monitors after attack conditions
(disabling inverters, batteries, IEDs, switches, etc.) are applied to the
feeder model.


## Requirements

### Windows is required

This script depends on `py_dss_interface`, which wraps the native OpenDSS
engine. The engine ships as a Windows DLL, so the co-simulation runs on
**Windows only**. It will not run on macOS or Linux without a separate OpenDSS
installation and interface layer.

### Python packages

Python 3.9 or newer is recommended. Install the dependencies:

```bash
pip install py_dss_interface numpy networkx
```

`math`, `random`, `hashlib`, `pathlib`, `os`, and `csv` are part of the
standard library and need no installation.

## Folder and file placement

The script locates the OpenDSS model **relative to its own location**. At
runtime it builds this path:

```
<folder containing the script>\123Bus_PV_OpenDSS_TestCopy\IEEE123Master.dss
```

So you must place the feeder folder **next to the script**, and the folder must
be named exactly:

```
123Bus_PV_OpenDSS_TestCopy1.1
```

> **Note on the folder name:** the code references the folder as
> `123Bus_PV_OpenDSS_TestCopy1.1` (with the `1.1` suffix). If your folder is
> named `123Bus_PV_OpenDSS_TestCopy` without the suffix, either rename the
> folder to match, or edit the `dss_file` line in `compute_opendss_impact()` to
> match your actual folder name.

Expected layout:

```
your_project_folder\
├── your_script.py
└── 123Bus_PV_OpenDSS_TestCopy1.1\
    ├── IEEE123Master.dss          <-- entry point compiled by the script
    ├── IEEE123Loads.DSS
    ├── IEEE123LoadsDaily.DSS
    ├── PVFile_singleDER.dss
    ├── Monitors.dss
    ├── BatteryFile_singleDER.dss
    └── ... (BESS daily shapes and any other redirected files)
```

`IEEE123Master.dss` is the entry point the script compiles. From there,
`IEEE123Master.dss` (and the script's own `Redirect` commands) pull in the
loads, PV, battery, and monitor definitions listed above. All of these files
must live inside the `123Bus_PV_OpenDSS_TestCopy1.1` folder.

### Output CSVs

During each solve the script exports monitor data and then reads voltage CSVs
of the form:

```
ieee123_mon_bus<NAME>voltage_1.csv
```

These are written to the **current working directory** (`os.getcwd()`), which
is wherever you launch Python from. Run the script from your project folder so
these files land in a predictable place. They are regenerated on each run.

## How to run

1. Open a terminal (Command Prompt, PowerShell, or an IDE terminal) on Windows.
2. Change into the folder that contains the script and the
   `123Bus_PV_OpenDSS_TestCopy1.1` folder:

   ```bash
   cd path\to\your_project_folder
   ```

3. Run the script:

   ```bash
   python your_script.py
   ```

   (Replace `your_script.py` with the actual filename.)

4. The script is **interactive**. It will prompt you for the device counts and
   the allowed vulnerabilities per device type. Example inputs:

   ```
   Number of IEDs: 3
   Number of Inverters: 3
   Number of Switches: 2
   Number of RTACs: 1
   Number of HMIs: 1
   Number of Firewalls: 1
   Number of Routers: 1
   Number of Batteries: 2

   Inverter allowed vulns (e.g., v1,v2,v9): v1,v2,v3
   RTAC allowed vulns (e.g., v2): v4
   Switch allowed vulns (e.g., v3): v5,v6
   IED allowed vulns (e.g., v4): v1,v8,v9
   HMI allowed vulns (e.g., v5): v10
   Firewall allowed vulns (e.g., v6): v11
   Router allowed vulns (e.g., v7): v12
   Battery allowed vulns (e.g., v8): v13,v14
   Server allowed vulns (optional):
   Workstation allowed vulns (optional):
   ```

   > The vulnerability strings you enter must match the ones the impact logic
   > checks (for example `v1`–`v14`, mapped to device codes `DEV01`–`DEV16`).
   > Vulnerabilities the OpenDSS logic does not recognize will still be part of
   > the graph search but will not trigger any attack action in the feeder.

5. The script then runs the demo loop (`run_count = 10` by default), printing
   per-run greedy paths, scores, percentiles, and a final summary across runs.

## What the output means

- **Score** = path product × OpenDSS impact for the best path found.
- **PopPct / RandBestPct** = where the greedy path's score falls relative to
  the full population of feasible paths, and relative to a random sample of the
  same size.
- **TotalFeasiblePaths** = number of unique v+device-safe paths at the search
  depth (`max_depth = 5`).

## Tuning knobs (edit near the bottom of the script)

- `max_depth` — length of the attack paths searched (default `5`).
- `run_count` — number of demo runs (default `10`).
- `k_per_device` — vulnerabilities assigned per device in `prepare_run`
  (default `1`; set to `3` for up to three v's per device).
- `compute_population` — set to `False` to skip the exhaustive population
  enumeration (faster, but no percentile metrics).

## Troubleshooting

- **`OpenDSS run failed` messages / impact returns 0.0** — usually means the
  `.dss` files could not be found or compiled. Confirm the folder name is
  exactly `123Bus_PV_OpenDSS_TestCopy1.1` and that `IEEE123Master.dss` plus all
  redirected files are inside it.
- **`ModuleNotFoundError: py_dss_interface`** — install it with
  `pip install py_dss_interface` in the same environment you run the script
  from.
- **No CSV files found** — the monitor export step did not run or the solve
  failed; check the OpenDSS compile output for errors in the `.dss` files.
