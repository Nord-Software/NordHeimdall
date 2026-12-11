"""Administrative installation request lifecycle."""

import fcntl
import json
import os
import re
import sys
import tempfile

from contextlib import contextmanager

from installation_requests import (
    QUEUE,
    RequestError,
    validate_queue,
    validate_request,
)

from system_installation import install_application


REQUEST_ID = re.compile(r"[a-f0-9]{32}")


@contextmanager
def queue_lock(queue):
    validate_queue(queue)

    descriptor = os.open(
        queue / ".lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600,
    )

    with os.fdopen(descriptor, "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def write_record(path, record):
    descriptor, temporary = tempfile.mkstemp(
        prefix=".review-",
        dir=path.parent,
    )

    try:
        with os.fdopen(descriptor, "w") as output:
            json.dump(record, output, indent=2)
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary, path)

        directory = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY,
        )

        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def resolve_request(queue, identifier, decision, installer, *, expected_uid=None):
    if (
        not isinstance(identifier, str)
        or not REQUEST_ID.fullmatch(identifier)
    ):
        raise RequestError("Invalid request identity.")

    if decision not in ("review", "deny"):
        raise RequestError("Invalid administrative decision.")

    path = queue / (identifier + ".json")

    with queue_lock(queue):
        if not path.is_file():
            raise RequestError("Installation request not found.")

        record = json.loads(path.read_text())

        if (
            record.get("request") != identifier
            or record.get("state") != "pending"
            or record.get("installationAuthorized") is not False
        ):
            raise RequestError("Request is not pending.")

        validate_request({
            key: record[key]
            for key in (
                "version",
                "operation",
                "package",
                "publisher",
            )
        })

        if type(record.get("uid")) is not int or record["uid"] <= 0:
            raise RequestError("Invalid requesting identity.")

        if expected_uid is not None and record["uid"] != expected_uid:
            raise RequestError("Request belongs to another session.")

        if decision == "deny":
            record["state"] = "denied"
            record["installationAuthorized"] = False

            write_record(path, record)
            return record

        record["state"] = "processing"
        record["installationAuthorized"] = None

        write_record(path, record)

    # Do not hold the queue lock during interactive review.
    # Thor independently authenticates and authorizes installation.

    try:
        result = installer(
            record["package"],
            record["publisher"],
        )

        record["exitCode"] = result

        if type(result) is int and result == 0:
            record["state"] = "published"
            record["installationAuthorized"] = True
        else:
            record["state"] = "failed"
            record["installationAuthorized"] = None

    except Exception as error:
        record["state"] = "failed"
        record["installationAuthorized"] = None
        record["error"] = str(error)

    with queue_lock(queue):
        write_record(path, record)

    return record


def review_request(identifier, decision, *, graphical_consent=False):
    if os.geteuid() != 0:
        raise RequestError("Administrative authority required.")

    if not sys.stdin.isatty():
        raise RequestError("Interactive administrative console required.")

    expected_uid = None

    if graphical_consent:
        import pwd

        if decision != "review":
            raise RequestError("Graphical consent requires review.")

        expected_uid = pwd.getpwnam("nordtest").pw_uid

    def review(package, publisher):
        print(
            f"Reviewing installation request: {identifier}",
            file=sys.stderr,
        )

        return (install_application(package, publisher, graphical_consent=True) if graphical_consent else install_application(package, publisher))

    return resolve_request(QUEUE, identifier, decision, review, expected_uid=expected_uid)
