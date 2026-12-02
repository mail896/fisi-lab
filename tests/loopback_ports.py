"""Reserve a free test HTTP port on loopback within the configured range."""
import errno
import os
import random


def server_in_range(server_type, handler):
    first = int(os.environ.get('LAB_TEST_PORT_MIN', '9301'))
    last = int(os.environ.get('LAB_TEST_PORT_MAX', '9349'))
    if not (1024 <= first <= last <= 65535):
        raise ValueError('Invalid LAB test port range')
    ports = list(range(first, last + 1))
    random.SystemRandom().shuffle(ports)
    for port in ports:
        try:
            return server_type(('127.0.0.1', port), handler)
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
    raise OSError(errno.EADDRINUSE, 'No free LAB test port in configured range')
