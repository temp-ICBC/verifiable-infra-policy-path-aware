"""Validation shared by the projection adapters. No chain access is performed."""

import hashlib
import re


def fields(obj, *names):
    if type(obj) is not dict or set(obj) != set(names):
        raise ValueError("expected fields " + ", ".join(names))


def rows(value):
    if type(value) is not list:
        raise ValueError("expected list of validator records")
    return value


def uint(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("expected unsigned 64-bit integer")
    return value


def decimal(value):
    if type(value) is not str or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        raise ValueError("expected canonical decimal string")
    return uint(int(value))


def lab_bytes(label, index, length):
    return hashlib.shake_256(f"committee/lab/{label}/{index}".encode("ascii")).digest(length)
