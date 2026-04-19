# ID Sync Local

Small local web app built with Python, SQLite, and `tcpdump`.

The app provides a minimal `set/get` UI and matches requests by observing TCP
timestamps on incoming connections.

## Run

```bash
python3 app.py
```

Open:

```text
http://127.0.0.1:20000
```

For LAN testing:

```bash
python3 app.py --host 0.0.0.0 --port 20000 --capture-interface en0,lo0
```

## Files

- `app.py`: HTTP server, tcpdump capture, and SQLite backend
- `index.html`: standalone UI
- `idsync.db`: runtime database

## Requirements

- `python3`
- `sudo -n tcpdump` must work for your user

## Notes

- Default port is `20000`
- The default capture interfaces are `en0,lo0`
- `idsync.db` is created automatically in the project root if it does not exist
- `localhost` and LAN access can behave differently because TCP timestamp
  behavior depends on OS, browser, and network path
