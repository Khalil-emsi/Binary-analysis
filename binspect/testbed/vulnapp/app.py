"""DELIBERATELY VULNERABLE. Sample input for `binspect scan`. Never deploy it.

Each function marked VULNERABLE has a safe twin below it. A useful scanner
reports the first and stays silent on the second.
"""

import hashlib
import os
import pickle
import random
import shlex
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)
db = sqlite3.connect("shop.db")
DB_PASSWORD = "Tr0ub4dor&3x-prod"  # VULNERABLE: CWE-798 (made-up value)


@app.route("/user")
def user():  # VULNERABLE: CWE-89. The input travels through two variables.
    name = request.args.get("name")
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return str(db.execute(query).fetchall())


@app.route("/user-safe")
def user_safe():
    name = request.args.get("name")
    return str(db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall())


@app.route("/ping")
def ping():  # VULNERABLE: CWE-78
    host = request.args["host"]
    return subprocess.check_output(f"ping -c 1 {host}", shell=True)


@app.route("/ping-safe")
def ping_safe():
    host = request.args["host"]
    os.system("logger ping " + shlex.quote(host))
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/cart", methods=["POST"])
def cart():  # VULNERABLE: CWE-502
    return str(pickle.loads(request.data))


@app.route("/config", methods=["POST"])
def config():  # VULNERABLE: CWE-502
    return str(yaml.load(request.data, Loader=yaml.Loader))


@app.route("/config-safe", methods=["POST"])
def config_safe():
    return str(yaml.safe_load(request.data))


@app.route("/hello")
def hello():  # VULNERABLE: CWE-1336
    return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")


@app.route("/hello-safe")
def hello_safe():
    return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args["name"])


@app.route("/download")
def download():  # VULNERABLE: CWE-22
    with open("files/" + request.args["file"]) as f:
        return f.read()


@app.route("/fetch")
def fetch():  # VULNERABLE: CWE-918, and CWE-295 for verify=False
    return requests.get(request.args["url"], verify=False).text


@app.route("/login")
def login():  # VULNERABLE: CWE-601, CWE-338, CWE-328
    session_token = str(random.randint(0, 999999))
    digest = hashlib.md5(request.args["password"].encode()).hexdigest()
    app.logger.info("%s %s", session_token, digest)
    return redirect(request.args["next"])


@app.route("/page")
def page():
    # Safe: a number cannot carry an injection.
    number = int(request.args["page"])
    return str(db.execute(f"SELECT * FROM items LIMIT 10 OFFSET {number}").fetchall())


if __name__ == "__main__":
    app.run(debug=True)  # VULNERABLE: CWE-489
