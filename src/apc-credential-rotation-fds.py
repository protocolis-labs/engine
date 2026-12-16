"""Linux adapter between Node's socket pairs and directional child FDs 3 and 4."""
import os
import resource
import subprocess
import sys


def input_pipe(fd):
    # The engine bounds each frame before sending it. These short pipes never
    # need a writer thread and reach EOF as soon as their one frame is read.
    with os.fdopen(os.dup(fd), "rb") as source:
        frame = source.read(45)
    if not 1 <= len(frame) <= 44:
        raise ValueError()
    reader, writer = os.pipe()
    try:
        os.write(writer, frame)
        os.dup2(reader, fd)
    finally:
        os.close(reader)
        os.close(writer)


def main():
    mode, *command = sys.argv[1:]
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    input_pipe(3)
    if mode == "reopen":
        input_pipe(4)
        os.execvp(command[0], command)
    # Relay only the replacement frame. The command inherits a write-only pipe,
    # and never inherits the socket connecting this helper to the engine.
    with os.fdopen(os.dup(4), "wb", buffering=0) as broker:
        reader, writer = os.pipe()
        os.dup2(writer, 4)
        os.close(writer)
        with os.fdopen(reader, "rb", buffering=0) as replacement:
            child = subprocess.Popen(command, pass_fds=(3, 4))
            os.close(3)
            os.close(4)
            count = 0
            while count <= 44:
                chunk = replacement.read(45 - count)
                if not chunk:
                    break
                broker.write(chunk)
                count += len(chunk)
            if count > 44:
                child.kill()
            return 0 if child.wait() == 0 and count <= 44 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, IndexError):
        sys.exit(1)
