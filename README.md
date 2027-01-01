# AI Log Investigation System · LogLens 2.0

LogLens is a local investigation workspace for one analyst. Bring related logs into a case, trace a suspicious sign-in back to its source records, record a decision and export a PDF. Flask serves the dashboard and its assets locally. SQLite is the default database.

![LogLens showing the synthetic gateway investigation and its event timeline](docs/dashboard.png)

## Try a one-minute investigation

1. Start the app and choose **Open sample**. The [synthetic gateway log](examples/gateway.jsonl) contains 230 events, including four successful sign-ins after repeated failures.
2. In **Priority events**, open **Login after failures** at 10:55:33 UTC. On the default settings, eight earlier failures match the same account, source IP and host. Select a linked record to inspect the evidence.
3. Expand **Isolation Forest** for the model inputs and cutoff. Compare the underlying rule points with the outlier contribution. Select a time on the graph to open the chronological view.
4. In **AI assistant**, choose **Which sign-ins followed failures?** to compare the four matches. Use **Review case** to record what still needs checking.
5. Open **Reports** to verify a source file or export the investigation. Try the [sample PDF](docs/sample-report.pdf) generated with an example analyst note.

[See the event details and linked failures](docs/event.png)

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

### Docker Compose

Run `docker compose up --build -d` and open [the local dashboard](http://127.0.0.1:5000). The included Compose configuration publishes only the loopback port. Waitress runs as a non-root user and stores SQLite data in the `loglens-data` volume. Run `docker compose down` to stop it and keep the volume. Use one app process so all requests share a session key.

## Import and review

Import up to 10 uniquely named files together. Each case supports 10 MiB of input, 25,000 events, 65,536 characters per record and 40 Mi characters of expanded records. An invalid file cancels the import. Reopening the same ordered files with identical names, contents and settings reuses the existing case.

- **Log explorer** filters by severity, detection, review status, source file or search text. Select an account, host or IP in event details to see related records. The timeline uses UTC, with an inclusive start and exclusive end.
- **Alerts** lists High and Critical events. Cases and individual events each have notes and four possible states — Open, Investigating, Resolved and False positive. Saved revisions prevent stale tabs from silently overwriting a newer review.
- **Reports** includes the latest 100 case actions and a SHA-256 digest for each original file. A digest match means the supplied bytes match those imported. Keep the originals separately. The database history is editable by anyone with database access.
- **Export PDF** uses ReportLab to summarize the whole case, including up to four highest-scoring correlated sign-ins, the first 12 alerts in chronological order, the conclusion and file hashes. CSV and JSON respect the current filters across all pages. CSV prefixes formula-like fields with an apostrophe. JSON preserves structured reasons and model inputs.

## Input formats

| Input | Expected records |
| --- | --- |
| `.log`, `.txt` | One nonblank line per event. Supports Linux syslog, SSH, mobile, and generic text. |
| `.json` | A JSON object or an array of objects. |
| `.jsonl`, `.ndjson` | One JSON object per nonblank line. See [gateway.jsonl](examples/gateway.jsonl). |
| `.csv` | A header with unique names and one event per row. Quoted fields are supported. |
| `.evtx` | Windows event log. Reads event ID, timestamp, computer, and named event data. |

Use UTF-8 or UTF-16 with a byte order mark for text files. Structured records work best with top-level fields such as `timestamp`, `host`, `ip`, `user`, `process`, `file`, `event_id`, and `message`. The parser recognizes common aliases such as `source_ip`, `TargetUserName`, and `@timestamp`. CSV and JSON array records are stored as normalized JSON. EVTX records are stored as XML. Keep the original files if you need byte-for-byte evidence.

## Interpreting scores

Each event starts with 10 points. The score is capped at 100. Medium begins at 40, High at 60 by default and Critical at 80. **Detection settings** adjusts the login window, minimum failures, High threshold and outlier points for future imports. Each new case saves its thresholds.

| Signal at default settings | Points | ATT&CK context |
| --- | ---: | --- |
| Failed login, including Windows event 4625 | 10 | |
| Fifth failure from an IP on the same host within ten minutes, increasing at ten failures | 40 or 60 | [T1110](https://attack.mitre.org/techniques/T1110/) |
| Successful login after five failures for the same IP, host and account, including event 4624 | 70 | [T1078](https://attack.mitre.org/techniques/T1078/) |
| EXE, APK, PS1 or DLL reference | 30 | |
| Failed or denied sudo operation | 30 | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| Isolation Forest outlier | 20 | |

The ATT&CK links provide context for review. A file extension, outlier or rule match alone cannot establish compromise.

Login rules use event time and break ties by input order. A matched sign-in clears the corresponding account history. Events without an IP never share a login history. Missing destinations match only other unknown destinations, which can still combine unrelated machines. Supply a destination host whenever possible. The parser recognizes ISO-prefixed SSH logs and traditional syslog. Offsets convert to UTC. Naive timestamps use UTC and yearless syslog uses the current UTC year. Undated records use a separate window of 20 record positions within one file and stay outside the time chart.

Isolation Forest fits the current import when at least 10 records have some feature variation. Features are cyclical UTC hour, log-scaled IP and account frequencies and a failed-login indicator. A score must fall below both −0.60 and the lower-decile cutoff. Ties at the cutoff are excluded. Frequencies use the whole case, including later events. Event details show the inputs and comparison, without claiming causal explanations. In exports, `ml_flag` means a model outlier and `anomaly` means High or Critical.

## Reproducible evaluation

Run `python -m investigator.evaluate` with the app dependencies installed. The [benchmark](investigator/evaluate.py) builds 291 synthetic events independently of the dashboard sample. It assigns labels by scenario before parsing. The 37 positives include early failures in each simulated incident and low-volume activity. Benign events include shared-IP retries, a password reset and routine maintenance. Labels never enter the model.

| Method | TP | FP | FN | TN | Precision | Recall | F1 | False positive rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rules only | 16 | 2 | 21 | 252 | 88.89% | 43.24% | 0.582 | 0.79% |
| Isolation Forest alone | 9 | 14 | 28 | 240 | 39.13% | 24.32% | 0.300 | 5.51% |
| Combined | 18 | 3 | 19 | 251 | 85.71% | 48.65% | 0.621 | 1.18% |

These are event-level results from one synthetic batch using scikit-learn 1.10.0. The rules and combined methods use the default High threshold. The model alone uses its outlier flag. Combining the two finds two additional positives and adds one false alert. Many early failures fall below the alert threshold by design. This exercise measures behavior on the fixture only. It cannot predict performance on real logs or future traffic.

## Optional local tools

Set variables in the same environment that starts the Python app. Restart the app after changing them.

| Variable | Behavior |
| --- | --- |
| `LOGLENS_PORT` | Changes the Python launcher's loopback port. Defaults to 5000. |
| `LOG_DB` | SQLite path or PostgreSQL connection URL. For PostgreSQL install `python -m pip install -r requirements-postgres.txt` and point the variable at a dedicated database where the app can create tables. Changing the backend starts a separate store. |
| `LOGLENS_MMDB` | Local path to a compatible MaxMind City database. The app looks up public IPs offline. The map shows up to 500 pins at once. Filter the list to narrow it down. The bundled sample uses labeled fictional cities. |
| `LOGLENS_OLLAMA_MODEL` | Name of an installed local model. **Generate draft** sends only fixed aggregate counts in a prompt to the [Ollama generate endpoint](https://docs.ollama.com/api/generate) at `127.0.0.1:11434`. Review any generated text before use. The four built-in questions work without Ollama. |

The optional Ollama connection uses the app process's own loopback interface. For a model running on the host, use the native Python launcher. The default Compose service runs independently.

## Storage and upgrades

Use LogLens on a trusted machine. There is no user authentication. Do not publish the server to a network. Database files, exports, browser history, HTTP access logs and backups may contain sensitive details.

- Stop the old app and back up its database before upgrading. Place a copy beside `app.py` as `database.db` or configure `LOG_DB`. The first launch adds missing schema fields. Previously ungrouped records appear in **Previous imports**. Existing scores remain unchanged. Reimport the originals for new explanations and hashes.
- Deleting a case removes its event records, evidence manifest and case history. Existing downloads, backups, old uploads and global settings remain. The original incident PDF in the repository is separate from the synthetic demo.

## Development

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
ruff check .
ruff format --check .
python -m investigator.evaluate
```

The tests create temporary SQLite databases. For PostgreSQL parity checks, set `LOGLENS_TEST_POSTGRES` to a disposable test database with schema creation privileges and run `python -m pytest -q tests/test_v2.py`. Each test creates its own schema. Discard the test database afterwards. [GitHub Actions](.github/workflows/test.yml) also builds the container and checks the sample-to-PDF flow.

Flask routes live in `app.py`. Parsing, scoring, storage, reporting, local analysis and evaluation are in `investigator/`. Templates and static assets ship with the app. Node is unnecessary at runtime. Rebuild the small Tailwind utility sheet after changing utility classes with `npx tailwindcss@3.4.17 -i ui/utilities.css -o static/vendor/utilities.css --content "./templates/*.html" --minify`.

The [bundled assets](static/vendor/) include Chart.js 4.5.1, Tailwind CSS 3.4.17 and Inter from Fontsource 5.3.2 with their licenses. The land outline uses world-atlas 110m data from [Natural Earth](https://www.naturalearthdata.com/about/terms-of-use/).
