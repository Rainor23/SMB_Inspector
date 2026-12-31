"""
Start the results dashboard.

Run it on its own from the repo root:

    python3 -m Site.run

or let the scanner start it after a scan with --serve. Both paths come
through apprun(), so there's one place that knows how to start the server.

Note: use `python3 -m Site.run`, not `python3 Site/run.py`. Running the file
directly puts Site/ itself on sys.path, and `from Site import app` then fails
because there's no Site package inside Site/.
"""

from Site import app


def apprun(host="127.0.0.1", port=5000, debug=False):
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    apprun()