# Flask Random Tarpit

A small Flask extension that returns an infinite random byte download for every route your app does not explicitly serve.

It is useful for wasting automated scanners that request things like:

- `/.env`
- `/wp-config.php.bak`
- `/docker-compose.yml`
- `/config.json`
- `/device.rsp?...`
- random probing paths

It also includes a readable stats page showing:

- total hits
- active streams
- total data sent
- total time wasted
- top IPs
- top paths
- recent hits

## Install locally

```bash
pip install -e .
```

## Basic usage

```python
from flask import Flask
from flask_random_tarpit import RandomTarpit

app = Flask(__name__, static_folder=None)

@app.route("/")
def index():
    return "Hello"

tarpit = RandomTarpit(
    stats_token="change-this-token",
)

# Register this after your normal routes.
tarpit.init_app(app)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
```

## Stats page

Open:

```text
/scanner-stats/change-this-token
```

Change the token before putting it online.

## Static files

Flask normally catches `/static/...` before a catch-all route can see it.

To make missing static files also fall into the tarpit, use:

```python
app = Flask(__name__, static_folder=None)

tarpit = RandomTarpit(
    stats_token="change-this-token",
    serve_missing_static=True,
)

tarpit.init_app(app)
```

Existing files in `static/` will still be served normally. Missing files will become random infinite downloads.

## Production note

Infinite streams keep workers busy. Use a threaded or multi-worker server.

Example:

```bash
gunicorn -w 4 --threads 8 -b 0.0.0.0:5000 app:app
```
