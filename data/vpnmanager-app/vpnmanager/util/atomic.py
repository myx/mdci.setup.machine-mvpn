try:
    # Posix based file locking (Linux, Ubuntu, macOS, etc.)
    #   A writer holds the file alone, readers share it. flock holds between
    #   threads of one process as well, lockf does not.
    import fcntl, os, stat


    def lock_file(f):
        fcntl.flock(f, fcntl.LOCK_EX if f.writable() else fcntl.LOCK_SH)


    def unlock_file(f):
        fcntl.flock(f, fcntl.LOCK_UN)
except ModuleNotFoundError:
    # Windows file locking
    import msvcrt, os


    def file_size(f):
        return os.path.getsize(os.path.realpath(f.name))


    def lock_file(f):
        msvcrt.locking(f.fileno(), msvcrt.LK_RLCK, file_size(f))


    def unlock_file(f):
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, file_size(f))


# Class for ensuring that all file operations are atomic, treat
# initialization like a standard call to 'open' that happens to be atomic.
# This file opener *must* be used in a "with" block.
class AtomicOpen:
    # Open the file with arguments provided by user. Then acquire
    # a lock on that file object (WARNING: Advisory locking).
    def __init__(self, path, mode='r'):
        self.path, self.new_path, self.held_file = path, None, None
        writing = 'w' in mode
        while not writing or os.path.exists(path):
            # open without truncating: the content stays until the lock is held
            self.file = open(path, mode, opener=lambda file_path, flags: os.open(file_path, flags & ~os.O_TRUNC, 0o666))
            lock_file(self.file)
            # a write replaces the file: a lock that waited on the old one is taken again
            if os.fstat(self.file.fileno()).st_ino == os.stat(path).st_ino:
                break
            self.file.close()
        if not writing:
            return
        before = os.stat(path) if os.path.exists(path) else None
        if os.access(os.path.dirname(path) or '.', os.W_OK) and (before is None or before.st_uid == os.geteuid()):
            # written beside the file and renamed over it: no reader meets a part of it
            self.held_file = self.file if before else None
            # a leading dot: no login name starts with one, so the file is never that of another login
            self.new_path = os.path.join(os.path.dirname(path), f'.{os.path.basename(path)}.new')
            self.file = open(self.new_path, mode)
            if before:
                os.chown(self.new_path, -1, before.st_gid)
                os.chmod(self.new_path, stat.S_IMODE(before.st_mode))
        else:
            # a file of another owner, or in a folder closed to us, keeps its owner: written in place
            if before is None:
                self.file = open(path, mode)
                lock_file(self.file)
            self.file.truncate()

    # Return the opened file object (knowing a lock has been obtained).
    def __enter__(self, *args, **kwargs):
        return self.file

    # Unlock the file and close the file object.
    def __exit__(self, exc_type=None, exc_value=None, traceback=None):
        # Flush to make sure all buffered contents are written to file.
        self.file.flush()
        os.fsync(self.file.fileno())
        if self.new_path:
            if exc_type is None:
                os.replace(self.new_path, self.path)
            else:
                os.remove(self.new_path)
        # Release the lock on the file.
        unlock_file(self.file)
        self.file.close()
        if self.held_file:
            unlock_file(self.held_file)
            self.held_file.close()
        # Handle exceptions that may have come up during execution, by
        # default any exceptions are raised to the user.
        if (exc_type != None):
            return False
        else:
            return True
