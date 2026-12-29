# AI Log Investigation System

**LogLens** is a local Flask and SQLite app for investigating security logs. Import related files together, review a timeline, and open an event to see its source record and the reasons for its score.

![Sample investigation with severity counts, activity over time, and filtered event controls](docs/dashboard.png)

## Start on Windows

Install **Python 3.11 or newer** with the Python launcher or add Python to PATH. Extract the project into a writable folder and double-click **Start LogLens.cmd**. On the first run it creates a virtual environment and downloads the packages in `requirements.txt`. It checks for changes to that file on subsequent runs.

Open [127.0.0.1:5000](http://127.0.0.1:5000) and choose **Open sample** to explore 230 synthetic events. Press Ctrl+C in the terminal to stop the server.

### Manual setup

From the project folder in PowerShell, run

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

On macOS or Linux, run

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

## Review an investigation

1. **Import** up to 10 uniquely named files together, with a combined limit of 10 MiB and 25,000 events. Each record may contain up to 65,536 characters. A failed import saves no events.
2. **Review the timeline and severity counts.** They describe the entire investigation. Select a severity or use the High & critical and Model outliers buttons to narrow the table.
3. **Inspect an event.** Select a row to see its score, matched rules, filename, record number, and source data. Select a user or IP to see its other events in this investigation.
4. **Export** CSV or JSON. The download includes all events matching the applied filters, across every page. The CSV writer prefixes potential spreadsheet formulas with an apostrophe. JSON preserves field values and includes structured score explanations.
5. **Reopen or delete** an investigation from history. Importing the same filenames and contents in the same order reopens the existing investigation. Events from separate investigations never influence each other's scores.

## Input formats

| Input | Expected records |
| --- | --- |
| `.log`, `.txt` | One nonblank line per event. Supports Linux syslog, SSH, mobile, and generic text. |
| `.json` | A JSON object or an array of objects. |
| `.jsonl`, `.ndjson` | One JSON object per nonblank line. See [gateway.jsonl](examples/gateway.jsonl). |
| `.csv` | A header with unique names and one event per row. Quoted fields are supported. |
| `.evtx` | Windows event log. Reads event ID, timestamp, computer, and named event data. |

Use UTF-8 or UTF-16 with a byte order mark for text files. Structured records work best with top-level fields such as `timestamp`, `host`, `ip`, `user`, `process`, `file`, `event_id`, and `message`. The parser recognizes common aliases such as `source_ip`, `TargetUserName`, and `@timestamp`. CSV and JSON array records are stored as normalized JSON. EVTX records are stored as XML. Keep the original files if you need byte-for-byte evidence.

## How scores work

An event starts at 10 points. The rules below add points, capped at 100. Scores of 40, 60, and 80 start the Medium, High, and Critical bands. Scores below 40 are Low.

| Signal | Added points |
| --- | ---: |
| Failed login, including Windows event 4625 | 10 |
| At least five failures from one IP in 10 minutes, starting with the fifth | 40 |
| At least ten failures from that IP in the window, replacing the 40-point bonus | 60 |
| Successful login after five failures for the same IP and account, including event 4624 | 70 |
| Executable or script reference with an EXE, APK, PS1, or DLL extension | 30 |
| Failed or denied sudo operation | 30 |
| Isolation Forest outlier | 20 |

The login rules use event time, with input order breaking ties. The matched account history clears after a flagged success. Events without a valid IP never share a login history. Times with offsets are converted to UTC. Timestamps without an offset are assumed to be UTC, and yearless syslog dates use the current UTC year. Undated events use a separate window spanning the previous 20 record positions in the same file. They are excluded from the timeline.

Rules work from the first event. Isolation Forest requires 10 or more events with varying features. It uses the hour of day, IP and user frequency, and login failure status. A model score must be below −0.60 and fall inside the lowest 10% with ties at the cutoff excluded. These thresholds are heuristics. Review findings against the surrounding activity before taking action. The exported `ml_flag` identifies model outliers. The legacy `anomaly` field identifies events at High or Critical severity.

## Local storage and upgrades

This is a single-user tool. The server binds to loopback with debug disabled and has no user authentication. Keep it on a trusted machine. After setup, log processing and the dashboard run locally. Searches can appear in browser history.

- SQLite stores parsed events, source records, and scores in `database.db` beside `app.py`. Set the `LOG_DB` environment variable to use another database file.
- To upgrade existing data, stop the old app, back up its database, and place a copy beside the new `app.py` before starting. The first launch groups existing rows under **Previous imports** and keeps the original scores. Reimport original files in a new investigation to get new scores and explanations.
- The new app keeps no permanent copy of an uploaded file outside the database. Older `uploads/` folders and existing exports are left untouched. Deleting an investigation removes its database records. It does not erase downloads or backups.
- Treat the database, old uploads, and exports as sensitive. Review files before committing them. The incident PDF is retained from the original repository.

## Development

The Flask routes live in `app.py`. Parsing, scoring, SQLite access, and chart preparation live in `investigator/`. Templates and browser assets are in `templates/` and `static/`.

In Windows PowerShell, run `& ".\Start LogLens.cmd" --test`. Alternatively, run the tests with the virtual environment's Python interpreter.

```bash
python -m unittest discover -s tests -v
```

Tests use temporary databases. The sample investigation uses synthetic records and documentation IP addresses.
