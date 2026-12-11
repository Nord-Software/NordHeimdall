"""Authenticated, non-authorizing installation requests."""

import fcntl
import json
import os
import pwd
import re
import socket
import stat
import struct
import sys
import uuid

from pathlib import Path


SOCKET = "/run/nord-heimdall/install.sock"

QUEUE = Path(
    "/ApplicationSpace/NordOS/System/Services/Heimdall/Requests"
)

MAX_MESSAGE = 4096
MAX_PENDING = 32
MAX_PER_USER = 4

PACKAGE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.npkg"
)

PUBLISHER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
)


class RequestError(ValueError):
    pass


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise RequestError("Duplicate request field.")

        result[key] = value

    return result


def validate_request(request):
    if (
        not isinstance(request, dict)
        or set(request) != {
            "version", "operation", "package", "publisher"
        }
        or type(request["version"]) is not int
        or request["version"] != 1
        or request["operation"] != "applications.install"
    ):
        raise RequestError("Invalid installation request.")

    for key, pattern in (
        ("package", PACKAGE),
        ("publisher", PUBLISHER),
    ):
        if (
            not isinstance(request[key], str)
            or not pattern.fullmatch(request[key])
        ):
            raise RequestError(f"Invalid {key}.")

    return dict(request)


def peer_identity(connection):
    credentials = connection.getsockopt(
        socket.SOL_SOCKET,
        socket.SO_PEERCRED,
        struct.calcsize("3i"),
    )

    pid, uid, gid = struct.unpack("3i", credentials)

    return pid, uid, gid


def receive_message(connection):
    with connection.makefile("rb") as stream:
        data = stream.readline(MAX_MESSAGE + 1)

    if (
        not data
        or len(data) > MAX_MESSAGE
        or not data.endswith(b"\n")
    ):
        raise RequestError("Invalid request size.")

    return json.loads(
        data,
        object_pairs_hook=unique_object,
    )


def send_message(connection, message):
    connection.sendall(
        json.dumps(message).encode("utf-8") + b"\n"
    )


def validate_queue(queue):
    information = queue.lstat()

    if (
        not stat.S_ISDIR(information.st_mode)
        or information.st_uid != os.geteuid()
        or information.st_mode & 0o077
    ):
        raise RequestError("Unprotected request queue.")


def read_queue(queue):
    return [
        json.loads(path.read_text())
        for path in sorted(queue.glob("*.json"))
    ]


def enqueue(queue, uid, request):
    request = validate_request(request)

    if type(uid) is not int or uid <= 0:
        raise RequestError("Invalid requesting identity.")

    validate_queue(queue)

    descriptor = os.open(
        queue / ".lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600,
    )

    with os.fdopen(descriptor, "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)

        pending = [
            record for record in read_queue(queue)
            if record["state"] in ("pending", "processing")
        ]

        owned = [
            record for record in pending
            if record["uid"] == uid
        ]

        for record in owned:
            if (
                record["package"] == request["package"]
                and record["publisher"] == request["publisher"]
            ):
                return record

        if (
            len(pending) >= MAX_PENDING
            or len(owned) >= MAX_PER_USER
        ):
            raise RequestError("Installation queue is full.")

        identifier = uuid.uuid4().hex

        record = {
            **request,
            "request": identifier,
            "uid": uid,
            "state": "pending",
            "installationAuthorized": False,
        }

        temporary = queue / ("." + identifier)
        destination = queue / (identifier + ".json")

        descriptor = os.open(
            temporary,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )

        try:
            with os.fdopen(descriptor, "w") as output:
                json.dump(record, output, indent=2)
                output.flush()
                os.fsync(output.fileno())

            os.replace(temporary, destination)

        finally:
            temporary.unlink(missing_ok=True)

        return record


def pending_requests(include_terminal=False):
    if os.geteuid() != 0:
        raise RequestError("Administrative authority required.")

    validate_queue(QUEUE)

    records = read_queue(QUEUE)

    if include_terminal:
        return records

    return [
        record for record in records
        if record["state"] in ("pending", "processing")
    ]


def serve(connection):
    connection.settimeout(5)

    try:
        if os.geteuid() != 0:
            raise RequestError("Invalid service authority.")

        _, uid, _ = peer_identity(connection)

        if uid == 0:
            raise RequestError("User session required.")

        account = pwd.getpwuid(uid)

        if account.pw_name in (
            "nord-install", "nord-payload"
        ):
            raise RequestError("Invalid user identity.")

        request = receive_message(connection)

        result = enqueue(QUEUE, uid, request)

        response = {
            "version": 1,
            "ok": True,
            "result": result,
        }

    except (RequestError, ValueError, OSError, KeyError):
        response = {
            "version": 1,
            "ok": False,
            "error": "Installation request rejected.",
        }

    send_message(connection, response)


def request_installation(package, publisher):
    request = validate_request({
        "version": 1,
        "operation": "applications.install",
        "package": package,
        "publisher": publisher,
    })

    with socket.socket(
        socket.AF_UNIX, socket.SOCK_STREAM
    ) as connection:

        connection.settimeout(10)
        connection.connect(SOCKET)

        send_message(connection, request)

        response = receive_message(connection)

    if (
        not isinstance(response, dict)
        or response.get("version") != 1
        or response.get("ok") is not True
    ):
        raise RequestError("Installation request failed.")

    return response["result"]


if __name__ == "__main__":
    if sys.argv[1:] != ["serve"]:
        raise SystemExit("Invalid service operation.")

    with socket.socket(fileno=0) as connection:
        serve(connection)
