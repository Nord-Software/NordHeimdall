"""Administrative installation request lifecycle."""

import fcntl
import grp
import json
import os
import pwd
import re
import select
import socket
import subprocess
import sys
import tempfile

from contextlib import contextmanager

from installation_requests import (
    QUEUE,
    RequestError,
    pending_requests,
    peer_identity,
    validate_queue,
    validate_request,
)

from system_installation import (
    IDENTIFIER,
    install_application,
    install_for_session,
    provision_for_session,
)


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


def resolve_request(
    queue, identifier, decision, installer, *, expected_uid=None, provision=None, reviewer_uid=None
):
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

        if reviewer_uid is not None:
            # Audit the account selected for PAM even if approval is declined.
            record["reviewerUid"] = reviewer_uid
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

        if provision is not None:
            if not isinstance(result, str) or not IDENTIFIER.fullmatch(result):
                raise RequestError("Missing verified publication identity.")
            # A verified publication remains published if User Space is
            # unavailable. Never repeat a system transaction to retry a pointer.
            record["application"] = result
            try:
                record["userProvisioned"] = provision(result) is True
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                record["userProvisioned"] = False
            result = 0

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
        if decision != "review":
            raise RequestError("Graphical consent requires review.")

        expected_uid = pwd.getpwnam("nordtest").pw_uid

    def review(package, publisher):
        print(
            f"Reviewing installation request: {identifier}",
            file=sys.stderr,
        )

        if graphical_consent:
            return install_application(package, publisher, graphical_consent=True)
        return install_application(package, publisher)

    return resolve_request(QUEUE, identifier, decision, review, expected_uid=expected_uid)


def check_roles(account, administrator):
    """The trusted launcher supplies both identities. The queue supplies neither role."""
    try:
        request = grp.getgrnam("nord-app-request").gr_gid
        admin = grp.getgrnam("nord-admin").gr_gid
        groups = os.getgrouplist(account.pw_name, account.pw_gid)
        if (min(account.pw_uid, account.pw_gid, administrator.pw_uid, administrator.pw_gid,
                admin, request) <= 0 or account.pw_uid == administrator.pw_uid
                or account.pw_name == administrator.pw_name
                or pwd.getpwuid(account.pw_uid) != account
                or pwd.getpwnam(account.pw_name) != account
                or pwd.getpwuid(administrator.pw_uid) != administrator
                or pwd.getpwnam(administrator.pw_name) != administrator
                or request not in groups or admin in groups
                or admin not in os.getgrouplist(administrator.pw_name, administrator.pw_gid)):
            raise RequestError("Invalid requester or administrator.")
    except (KeyError, OverflowError) as error:
        raise RequestError("Installation identity unavailable.") from error


def review_session_request(identifier, account, channel, *, administrator=None):
    if os.geteuid() != 0 or account.pw_uid <= 0:
        raise RequestError("Invalid installation session.")

    def install(package, publisher):
        if administrator is not None:
            check_roles(account, administrator)
            # Thor uses this UID only to select and revalidate the PAM account.
            return install_for_session(package, publisher, administrator, channel)
        return install_for_session(package, publisher, account, channel)

    def provision(app):
        if administrator is not None:
            check_roles(account, administrator)
        return provision_for_session(account, app)

    return resolve_request(
        QUEUE, identifier, "review", install,
        expected_uid=account.pw_uid,
        reviewer_uid=administrator.pw_uid if administrator is not None else None,
        provision=provision,
    )


def review_session(uid, descriptor, *, request_id=None, administrator_uid=None):
    """Serve only the desktop selected by the isolated session launcher."""
    if os.geteuid() != 0 or uid <= 0 or descriptor < 3:
        raise RequestError("Invalid installation session.")
    if request_id is not None or administrator_uid is not None:
        if (not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id)
                or type(administrator_uid) is not int or administrator_uid <= 0):
            raise RequestError("Separate authorization requires one request and an administrator.")
    try:
        account = pwd.getpwuid(uid)
        if request_id is not None:
            administrator = pwd.getpwuid(administrator_uid)
            check_roles(account, administrator)
    except (KeyError, OverflowError) as error:
        raise RequestError("Unknown installation session.") from error

    with socket.socket(fileno=descriptor) as channel:
        channel.set_inheritable(False)
        if (
            channel.family != socket.AF_UNIX
            or channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
            or channel.getsockname() or channel.getpeername()
            or peer_identity(channel)[1] != 0
        ):
            raise RequestError("Invalid authorization channel.")

        if request_id is not None:
            # Never scan for other work on a delegated channel.
            result = review_session_request(request_id, account, channel, administrator=administrator)
            return 0 if result["state"] == "published" and result.get("userProvisioned") is True else 1

        # Only Thor may receive replies, synchronously during a review.
        # Readability while idle means a disconnect or an unsolicited packet.
        last_scan = None
        while not select.select([channel], [], [], 1)[0]:
            # Enqueue and status changes both atomically replace directory
            # entries. Avoid re-reading every completed transaction while idle.
            revision = QUEUE.stat().st_mtime_ns
            if revision == last_scan:
                continue
            pending = next((
                record for record in pending_requests()
                if record["uid"] == uid and record["state"] == "pending"
            ), None)
            if pending is None:
                last_scan = revision
                continue
            if pwd.getpwuid(uid) != account:
                raise RequestError("Installation session identity changed.")
            try:
                result = review_session_request(pending["request"], account, channel)
            except RequestError:
                # Another reviewer may have obtained the queue lock first.
                continue
            print(
                f"Installation {result['request']} {result['state']} "
                f"provisioned={result.get('userProvisioned', False)}",
                flush=True,
            )
    return 1
