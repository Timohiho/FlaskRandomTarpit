from flask import Flask
from flask_random_tarpit import RandomTarpit

app = Flask(__name__, static_folder=None)


@app.route("/")
def index():
    return {
        "status": "ok",
        "message": "This is a real route."
    }


@app.route("/health")
def health():
    return {
        "status": "healthy"
    }


tarpit = RandomTarpit(
    stats_token="change-this-token",
    serve_missing_static=True,
)

# Important: register after your real routes.
tarpit.init_app(app)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5005)
