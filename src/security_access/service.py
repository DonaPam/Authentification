"""Optional Unix-domain-socket boundary for a service-account deployment.

The interactive shell currently uses the same application API for local use. This
module provides the Linux socket identity primitive used when deploying a separate
service process: the kernel, rather than client input, supplies the peer UID.
"""

from __future__ import annotations

import socket
import struct
import json
import os
import threading
from pathlib import Path

from .errors import AuthenticationError
from .application import SecurityAccessSystem
from .models import ConfidentialityLevel, Permission, User


def peer_uid(connection: socket.socket) -> int:
    """Return the connected Linux process UID using SO_PEERCRED."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise AuthenticationError("Unix peer credential authentication requires Linux SO_PEERCRED.")
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", credentials)
    return uid


class SecurityAccessService:
    """Serve authorization decisions over a Unix socket using kernel peer credentials."""

    def __init__(self, system: SecurityAccessSystem, socket_path: Path) -> None:
        self.system = system
        self.socket_path = socket_path
        self.running = False

    def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.socket_path.parent.chmod(0o750)
        self.socket_path.unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        listener.listen(32)
        self.running = True
        try:
            while self.running:
                connection, _ = listener.accept()
                threading.Thread(target=self._handle, args=(connection,), daemon=True).start()
        finally:
            listener.close()
            self.socket_path.unlink(missing_ok=True)

    def stop(self) -> None:
        self.running = False

    def _handle(self, connection: socket.socket) -> None:
        with connection:
            try:
                raw = connection.recv(65536)
                request = json.loads(raw.decode("utf-8"))
                uid = peer_uid(connection)
                user = self.system.users.get_user_by_uid(uid)
                if not user.active:
                    raise AuthenticationError("This user account is inactive.")
                result = self._dispatch(user, request)
                response = {"ok": True, "result": result}
            except Exception as error:
                response = {"ok": False, "error": str(error), "error_type": error.__class__.__name__}
            connection.sendall(json.dumps(response).encode("utf-8"))

    def _dispatch(self, user: User, request: dict[str, object]) -> object:
        command = request["command"]
        args = request.get("args", [])
        if not isinstance(command, str) or not isinstance(args, list):
            raise ValueError("Invalid service request.")
        if command == "authenticate":
            return self._serialize_user(user)
        if command == "logout":
            self.system.logout(user)
            return None
        if command == "files_list":
            return self.system.list_files(user)
        if command == "files_create":
            self.system.create_file(user, str(args[0]), str(args[1]), ConfidentialityLevel(str(args[2])))
            return None
        if command == "files_read":
            return self.system.read_file(user, str(args[0]))
        if command == "files_write":
            self.system.write_file(user, str(args[0]), str(args[1]))
            return None
        if command == "files_delete":
            self.system.delete_file(user, str(args[0]))
            return None
        if command == "files_attrs":
            metadata = self.system.file_attributes(user, str(args[0]))
            return {"owner": metadata.owner, "label": metadata.confidentiality_level.value}
        if command == "users_list":
            return [self._serialize_user(item) for item in self.system.list_users(user)]
        if command == "users_add":
            item = self.system.create_user(
                user,
                str(args[0]),
                str(args[1]),
                ConfidentialityLevel(str(args[2])),
                {Permission(value) for value in str(args[3]).split(",") if value},
                int(args[4]) if len(args) > 4 else None,
            )
            return self._serialize_user(item)
        if command == "users_update":
            changes = dict(args[1])
            if "confidentiality_level" in changes:
                changes["confidentiality_level"] = ConfidentialityLevel(str(changes["confidentiality_level"]))
            if "permissions" in changes:
                changes["permissions"] = {Permission(value) for value in changes["permissions"]}
            item = self.system.update_user(user, str(args[0]), **changes)
            return self._serialize_user(item)
        if command == "users_delete":
            self.system.delete_user(user, str(args[0]))
            return None
        raise ValueError("Unknown service command.")

    @staticmethod
    def _serialize_user(user: User) -> dict[str, object]:
        return {
            "username": user.username,
            "linux_uid": user.linux_uid,
            "level": user.confidentiality_level.value,
            "permissions": sorted(permission.value for permission in user.permissions),
            "active": user.active,
        }


if __name__ == "__main__":
    from .configuration import AppConfig

    config = AppConfig.from_environment()
    system = SecurityAccessSystem(config)
    SecurityAccessService(system, config.socket_path).start()
