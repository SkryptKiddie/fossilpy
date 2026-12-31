#!/usr/bin/env python3
"""Read-only inspection tools for Plan 9 Fossil images."""
# > "A paleontologist is a scientist who studies prehistoric life on Earth primarily through the examination of fossils."
# > "Plan 9 from Bell Labs saw four official editions between 1992 and 2002."
# > "Fossil is the default file system in Plan 9 from Bell Labs."

import argparse
import contextlib
import hashlib
import json
import os
import stat
import struct
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone


HEADER_OFFSET = 128 * 1024
HEADER_MAGIC = b"\x37\x76\xae\x89"
ZERO_SCORE = bytes.fromhex("da39a3ee5e6b4b0d3255bfef95601890afd80709")
ENTRY_SIZE = 40
MODE_DIR = 1 << 15
MODE_SNAPSHOT = 1 << 20


class FossilError(Exception):
    pass


def unwhack(data, expected_size):
    if expected_size < 0 or expected_size > 56 * 1024:
        raise FossilError("invalid Venti decompressed size")
    position = 0
    buffer = 0
    available = 0
    output = bytearray()
    literal_history = 15
    offset_bits = (5, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 12, 13)
    offset_base = (0, 0x20, 0x40, 0x60, 0x80, 0xC0, 0x100, 0x180,
                   0x200, 0x300, 0x400, 0x600, 0x800, 0xC00, 0x1000, 0x2000)

    def bits(count, consume=True):
        nonlocal position, buffer, available
        while available < count:
            if position >= len(data):
                raise FossilError("truncated Venti compressed block")
            buffer = (buffer << 8) | data[position]
            position += 1
            available += 8
        value = (buffer >> (available - count)) & ((1 << count) - 1)
        if consume:
            available -= count
            buffer &= (1 << available) - 1
        return value

    while len(output) < expected_size:
        prefix = bits(5, consume=False)
        if prefix < 16:
            if literal_history & 15:
                value = bits(9) & 255
            else:
                value = bits(8) & 127
                if value < 32:
                    extra = 2 if value < 24 else 3
                    value = (((value << extra) | bits(extra)) - 64) & 255
            output.append(value)
            literal_history = ((literal_history << 1) | (value < 32 or value > 127)) & 15
            continue
        if prefix < 24:
            length = 3
            bits(2)
        elif prefix < 28:
            length = 4
            bits(3)
        elif prefix < 30:
            length = 5 if prefix == 28 else 6
            bits(5)
        else:
            code = bits(6) - 0x3C
            length = 7
            group_size = 1
            shift = 1
            while code >= group_size:
                length += group_size
                code = ((code - group_size) << 1) | bits(1)
                group_size <<= shift
                shift ^= 1
                if length > expected_size:
                    raise FossilError("invalid Venti compressed match length")
            length += code
        index = bits(4)
        distance = offset_base[index] + bits(offset_bits[index]) + 1
        if distance > len(output) or length > expected_size - len(output):
            raise FossilError("invalid Venti compressed match")
        for _ in range(length):
            output.append(output[-distance])
    if (len(data) - position) * 8 + available >= 8:
        raise FossilError("extra data in Venti compressed block")
    return bytes(output)


@dataclass
class Stream:
    generation: int
    pointer_size: int
    data_size: int
    flags: int
    depth: int
    size: int
    score: bytes
    tag: int
    snapshot_epoch: int
    in_snapshot: bool = False

    @classmethod
    def unpack(cls, data):
        if len(data) != ENTRY_SIZE:
            raise FossilError("truncated stream entry")
        generation, pointer_size, data_size, flags = struct.unpack_from(">IHHB", data)
        depth = (flags >> 2) & 7
        size = int.from_bytes(data[14:20], "big")
        if flags & 0x20:
            score = bytes(16) + data[36:40]
            tag = int.from_bytes(data[32:36], "big")
            epoch = int.from_bytes(data[28:32], "big")
        else:
            score = data[20:40]
            tag = epoch = 0
        return cls(generation, pointer_size, data_size, flags, depth, size, score, tag, epoch)


class Cursor:
    def __init__(self, data):
        self.data = data
        self.position = 0

    def take(self, length):
        if length < 0 or self.position + length > len(self.data):
            raise FossilError("truncated directory metadata")
        result = self.data[self.position:self.position + length]
        self.position += length
        return result

    def number(self, length):
        return int.from_bytes(self.take(length), "big")

    def string(self):
        return self.take(self.number(2)).decode("utf-8", "surrogateescape")


def unpack_dir(data, prefix_only=False):
    cursor = Cursor(data)
    if cursor.number(4) != 0x1C4D9072:
        raise FossilError("invalid directory entry magic")
    version = cursor.number(2)
    if version not in (7, 8, 9):
        raise FossilError(f"unsupported directory entry version {version}")
    result = {"name": cursor.string(), "entry": cursor.number(4)}
    if version == 9:
        result.update(generation=cursor.number(4), meta_entry=cursor.number(4),
                      meta_generation=cursor.number(4))
    else:
        result.update(generation=0, meta_entry=result["entry"] + 1, meta_generation=0)
    result["qid"] = cursor.number(8)
    if version == 7:
        cursor.take(20)
    for field in ("uid", "gid", "muid"):
        result[field] = cursor.string()
    for field in ("mtime", "mcount", "ctime", "atime", "mode"):
        result[field] = cursor.number(4)
    result["options"] = []
    if prefix_only:
        return result, cursor.position
    while cursor.position < len(data):
        kind = cursor.number(1)
        payload = cursor.take(cursor.number(2))
        result["options"].append({"type": kind, "data_hex": payload.hex()})
    return result


def unpack_meta(data):
    if len(data) < 12:
        raise FossilError("truncated metadata block")
    magic, size, free, maxindex, count = struct.unpack_from(">IHHHH", data)
    if magic not in (0x5656FC79, 0x5656FC7A):
        raise FossilError("invalid metadata block magic")
    minimum = 12 + maxindex * 4
    if not (minimum <= size <= len(data)) or count > maxindex or free > size:
        raise FossilError("invalid metadata block bounds")
    for index in range(count):
        offset, length = struct.unpack_from(">HH", data, 12 + index * 4)
        if offset < minimum or length < 8 or offset + length > size:
            raise FossilError("invalid metadata entry bounds")
        yield unpack_dir(data[offset:offset + length])


def mode_string(mode):
    unix_mode = mode & 0o777
    if mode & (1 << 9):
        unix_mode |= stat.S_ISVTX
    if mode & (1 << 10):
        unix_mode |= stat.S_ISUID
    if mode & (1 << 11):
        unix_mode |= stat.S_ISGID
    if mode & MODE_DIR:
        unix_mode |= stat.S_IFDIR
    elif mode & (1 << 14):
        unix_mode |= stat.S_IFLNK
    else:
        unix_mode |= stat.S_IFREG
    return stat.filemode(unix_mode)


def display_name(value):
    if value and all(33 <= ord(char) < 127 and char not in '\\"' for char in value):
        return value
    return json.dumps(value, ensure_ascii=True)


def enable_windows_ansi():
    import ctypes
    try:
        kernel = ctypes.windll.kernel32
        kernel.GetStdHandle.restype = ctypes.c_void_p
        kernel.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode))
                    and kernel.SetConsoleMode(handle, mode.value | 4))
    except (AttributeError, OSError):
        return False


def use_color(output):
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb" or not output.isatty():
        return False
    return os.name != "nt" or enable_windows_ansi()


def long_listing(record, stream, color=False):
    modified = datetime.fromtimestamp(record["mtime"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    name = display_name(record["name"])
    if record["mode"] & MODE_DIR:
        name += "/"
        if color:
            name = "\x1b[1;34m" + name + "\x1b[0m"
    elif color and not record["mode"] & (1 << 14) and record["mode"] & 0o111:
        name = "\x1b[1;32m" + name + "\x1b[0m"
    return (f"{mode_string(record['mode'])} {display_name(record['uid']):<8} "
            f"{display_name(record['gid']):<8} {stream.size:>10} "
            f"{modified} UTC {name}")


def stat_listing(path, record, stream):
    mode = record["mode"]
    permissions = (mode & 0o777) | ((mode & (1 << 9)) and stat.S_ISVTX) | \
        ((mode & (1 << 10)) and stat.S_ISUID) | ((mode & (1 << 11)) and stat.S_ISGID)
    kind = "directory" if mode & MODE_DIR else "symbolic link" if mode & (1 << 14) else "regular file"
    def timestamp(value):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S +0000")

    return (f"       File: {display_name(path)}\n"
            f"       Type: {kind}\n"
            f"       Size: {stream.size} bytes\n"
            f"        QID: {record['qid']}\n"
            f"Permissions: {permissions:04o} ({mode_string(mode)})\n"
            f"Plan 9 mode: {mode:#010x}\n"
            f"      Owner: {display_name(record['uid'])}\n"
            f"      Group: {display_name(record['gid'])}\n"
            f" Data block: {stream.data_size} bytes\n"
            f"   Accessed: {timestamp(record['atime'])}\n"
            f"   Modified: {timestamp(record['mtime'])}\n"
            f"    Changed: {timestamp(record['ctime'])}")


def bodyfile_line(path, record, stream):
    raw_path = path.encode("utf-8", "surrogateescape")
    name = "".join(
        "\\\\" if byte == 92 else
        f"%{byte:02X}" if byte in (37, 124) else
        chr(byte) if 32 <= byte < 127 else f"\\x{byte:02X}"
        for byte in raw_path
    )
    fields = ("0", name, record["qid"], mode_string(record["mode"]), 4294967295, 4294967295,
              stream.size, record["atime"], record["mtime"], record["ctime"], 0)
    return "|".join(str(field) for field in fields)


class Venti:
    def __init__(self, fs, offset, length):
        self.fs = fs
        self.offset = offset
        self.length = length
        header = fs.read_at(offset + 256 * 1024, 16)
        magic, version, block_size, arena_base = struct.unpack(">IIII", header)
        if (magic != 0xA9E4A5E7 or version != 3 or block_size < 512
                or block_size > 65536 or block_size & (block_size - 1)):
            raise FossilError("invalid Venti arena partition header")
        table_start = (256 * 1024 + 512 + block_size - 1) & ~(block_size - 1)
        if not table_start < arena_base <= min(length, table_start + 32 * 1024 * 1024):
            raise FossilError("invalid Venti arena map bounds")
        table = fs.read_at(offset + table_start, arena_base - table_start).split(b"\0", 1)[0]
        try:
            lines = table.decode("ascii").splitlines()
            count = int(lines[0])
            if count < 0 or count > 31744 or len(lines) < count + 1:
                raise ValueError("invalid arena count")
            arenas = []
            last_end = arena_base
            for line in lines[1:count + 1]:
                name, start_text, end_text = line.split("\t")
                start, end = int(start_text), int(end_text)
                if (not name or start < last_end or end > length or end - start < 2 * block_size
                        or start % block_size or end % block_size):
                    raise ValueError("invalid arena extent")
                arenas.append((name, start, end))
                last_end = end
        except (ValueError, IndexError, UnicodeError) as error:
            raise FossilError(f"invalid Venti arena map: {error}") from error
        self.block_size = block_size
        self.arenas = arenas
        self.index = None
        self.warned_tail = False

    def build_index(self):
        index = {}
        for name, start, end in self.arenas:
            head = self.fs.read_at(self.offset + start, 88)
            magic, version = struct.unpack_from(">II", head)
            disk_name = head[8:72].split(b"\0", 1)[0]
            arena_block_size, arena_size = struct.unpack_from(">IQ", head, 72)
            if (magic != 0xD15C4EAD or version not in (4, 5) or disk_name != name.encode("ascii")
                    or arena_block_size != self.block_size or arena_size != end - start):
                raise FossilError(f"invalid Venti arena header: {name}")
            clump_magic = 0xD15CB10C if version == 4 else struct.unpack_from(">I", head, 84)[0]
            tail = self.fs.read_at(self.offset + end - self.block_size, 128)
            tail_magic, tail_version = struct.unpack_from(">II", tail)
            tail_name = tail[8:72].split(b"\0", 1)[0]
            count = struct.unpack_from(">I", tail, 72)[0]
            used_offset = 92 if version == 5 else 88
            if version == 5 and struct.unpack_from(">I", tail, 88)[0] != clump_magic:
                raise FossilError(f"Venti arena clump magic mismatch: {name}")
            used = struct.unpack_from(">Q", tail, used_offset)[0]
            if (tail_magic != 0xF2A14EAD or tail_version != version or tail_name != name.encode("ascii")
                    or used > end - start - 2 * self.block_size or count > used // 38):
                raise FossilError(f"invalid Venti arena trailer: {name}")
            position = self.offset + start + self.block_size
            limit = position + used
            for _ in range(count):
                if position + 38 > limit:
                    raise FossilError(f"truncated Venti arena: {name}")
                header = self.fs.read_at(position, 38)
                entry_magic, disk_type, size, expanded = struct.unpack_from(">IBHH", header)
                score = header[9:29]
                encoding = header[29]
                if (entry_magic != clump_magic or position + 38 + size > limit
                        or expanded > 56 * 1024 or encoding not in (1, 2)
                        or encoding == 1 and size != expanded
                        or encoding == 2 and size >= expanded):
                    raise FossilError(f"invalid Venti clump at image offset {position}")
                index.setdefault((score, disk_type), (position + 38, size, expanded, encoding, False, name))
                position += 38 + size
            if position != limit:
                raise FossilError(f"Venti arena used size mismatch: {name}")
            tail_limit = self.offset + end - self.block_size
            while position + 38 <= tail_limit:
                header = self.fs.read_at(position, 38)
                entry_magic, disk_type, size, expanded = struct.unpack_from(">IBHH", header)
                if entry_magic == 0:
                    break
                encoding = header[29]
                if (entry_magic != clump_magic or position + 38 + size > tail_limit
                        or expanded > 56 * 1024 or encoding not in (1, 2)
                        or encoding == 1 and size != expanded
                        or encoding == 2 and size >= expanded):
                    raise FossilError(f"invalid Venti arena tail at image offset {position}")
                index.setdefault((header[9:29], disk_type), (position + 38, size, expanded, encoding, True, name))
                position += 38 + size
        self.index = index

    def read(self, score, block_type, trace=None):
        if self.index is None:
            self.build_index()
        depth = block_type & 7
        disk_type = 2 + depth if depth else (2 if block_type & 8 else 13)
        entry = self.index.get((score, disk_type))
        if entry is None:
            raise FossilError(f"Venti block not found: {score.hex()} (type {block_type})")
        position, size, expanded, encoding, from_tail, arena_name = entry
        payload = self.fs.read_at(position, size)
        data = payload if encoding == 1 else unwhack(payload, expanded)
        if len(data) != expanded or hashlib.sha1(data).digest() != score:
            raise FossilError(f"Venti block failed integrity check: {score.hex()}")
        if len(data) > self.fs.block_size:
            raise FossilError("Venti block exceeds filesystem block size")
        if trace is not None:
            trace.append({"source": "venti", "score": score.hex(), "block_type": block_type, "arena": arena_name,
                          "disk_type": disk_type, "clump_offset": position - 38,
                          "payload_offset": position, "stored_size": size, "decoded_size": expanded,
                          "encoding": "whack" if encoding == 2 else "uncompressed",
                          "arena_tail": from_tail, "score_verified": True})
        if from_tail and not self.warned_tail:
            print("warning: using a verified Venti block beyond the arena trailer's recorded end", file=sys.stderr)
            self.warned_tail = True
        if depth:
            data = data[:len(data) // 20 * 20]
            data += ZERO_SCORE * ((self.fs.block_size - len(data)) // 20)
        return data.ljust(self.fs.block_size, b"\0")


class Fossil:
    def __init__(self, image, offset, load_root=True):
        self.image = image
        self.offset = offset
        image.seek(0, os.SEEK_END)
        self.length = image.tell()
        if offset < 0:
            raise FossilError("negative filesystem offset")
        header = self.read_at(offset + HEADER_OFFSET, 24)
        magic, version, self.block_size, self.superblock, self.labels, self.data, self.end = (
            struct.unpack(">IHHIIII", header)
        )
        if (magic != 0x3776AE89 or version != 1 or self.block_size < 512
                or self.block_size % 512 or not 0 < self.superblock < self.labels < self.data < self.end
                or offset + self.end * self.block_size > self.length):
            raise FossilError("invalid or truncated Fossil header at this offset")
        if (self.data - self.labels) * (self.block_size // 14) < self.end - self.data:
            raise FossilError("label area is too small for data blocks")
        superdata = self.read_at(offset + self.superblock * self.block_size, 182)
        magic, version, self.epoch_low, self.epoch_high, self.qid, self.active = struct.unpack_from(
            ">IHIIQI", superdata
        )
        if magic != 0x2340A3B1 or version != 1 or not 0 < self.epoch_low <= self.epoch_high or not self.qid:
            raise FossilError("invalid Fossil superblock")
        self.name = superdata[54:182].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        self.venti = None
        if not load_root:
            return
        root = self.block(self.active, 8, 1)
        root_stream = self.entry(root[:ENTRY_SIZE])
        root_entries = self.stream_block(root_stream, 0)
        self.root_data = self.entry(root_entries[:40])
        self.root_meta = self.entry(root_entries[40:80])
        root_info = self.entry(root_entries[80:120])
        entries = list(unpack_meta(self.stream_block(root_info, 0)))
        if len(entries) != 1:
            raise FossilError("root metadata must contain one entry")
        self.root_dir = entries[0]

    def read_at(self, offset, length):
        if offset < 0 or length < 0 or offset + length > self.length:
            raise FossilError("read outside image")
        self.image.seek(offset)
        data = self.image.read(length)
        if len(data) != length:
            raise FossilError("short read from image")
        return data

    def block(self, address, block_type, tag, trace=None):
        label = self.label(address)
        state = label["state"]
        actual_type = label["type"]
        epoch = label["epoch"]
        epoch_close = label["epoch_close"]
        actual_tag = label["tag"]
        if (not state & 1 or state & ~15 or actual_type != block_type or actual_tag != tag
                or epoch == 0 or (bool(state & 8) != (epoch_close != 0xFFFFFFFF))):
            raise FossilError(f"block {address} label mismatch (state={state:#x}, type={actual_type}, tag={actual_tag})")
        data = self.read_at(label["data_offset"], self.block_size)
        if trace is not None:
            trace.append({"source": "local", "block_type": block_type,
                          "expected_tag": tag, "label": label})
        return data

    def label(self, address):
        if address < 0 or address >= self.end - self.data:
            raise FossilError(f"data block {address} outside filesystem")
        labels_per_block = self.block_size // 14
        label_offset = (self.offset + (self.labels + address // labels_per_block) * self.block_size
                        + address % labels_per_block * 14)
        state, actual_type, epoch, epoch_close, actual_tag = struct.unpack(">BBIII", self.read_at(label_offset, 14))
        return {"address": address, "label_offset": label_offset,
                "data_offset": self.offset + (self.data + address) * self.block_size,
                "state": state, "type": actual_type, "epoch": epoch,
                "epoch_close": epoch_close, "tag": actual_tag}

    def raw_block(self, address):
        label = self.label(address)
        return self.read_at(label["data_offset"], self.block_size)

    def labels_iter(self):
        labels_per_block = self.block_size // 14
        count = self.end - self.data
        for start in range(0, count, labels_per_block):
            label_offset = self.offset + (self.labels + start // labels_per_block) * self.block_size
            data = self.read_at(label_offset, self.block_size)
            for index in range(min(labels_per_block, count - start)):
                state, block_type, epoch, epoch_close, tag = struct.unpack_from(">BBIII", data, index * 14)
                address = start + index
                yield {"address": address, "label_offset": label_offset + index * 14,
                       "data_offset": self.offset + (self.data + address) * self.block_size,
                       "state": state, "type": block_type, "epoch": epoch,
                       "epoch_close": epoch_close, "tag": tag}

    def deleted_candidates(self, pattern=None):
        if pattern == b"":
            raise FossilError("search pattern must not be empty")
        for label in self.labels_iter():
            state = label["state"]
            if state == 0:
                allocation = "free"
                label_valid = True
            elif state != 255 and state & 8:
                allocation = "closed"
                label_valid = bool(state & 1) and not state & ~15 and label["type"] < 16
                label_valid = (label_valid and label["epoch"] > 0
                               and label["epoch"] <= label["epoch_close"] < 0xFFFFFFFF)
            else:
                continue
            data = self.read_at(label["data_offset"], self.block_size)
            if pattern is None and not any(data):
                continue
            matches = []
            match_count = 0
            if pattern is not None:
                start = 0
                while True:
                    match = data.find(pattern, start)
                    if match < 0:
                        break
                    match_count += 1
                    if len(matches) < 128:
                        matches.append(match)
                    start = match + 1
                if not match_count:
                    continue
            candidate = {"status": "candidate", "allocation": allocation,
                         "label_valid": label_valid, "label": label,
                         "nonzero_bytes": sum(byte != 0 for byte in data),
                         "sha256": hashlib.sha256(data).hexdigest(),
                         "matches": matches, "match_count": match_count, "metadata": []}
            if data[:4] in (b"\x56\x56\xfc\x79", b"\x56\x56\xfc\x7a"):
                try:
                    records = list(unpack_meta(data))
                    for index, record in enumerate(records):
                        offset, length = struct.unpack_from(">HH", data, 12 + index * 4)
                        record.update(block_offset=offset, image_offset=label["data_offset"] + offset,
                                      record_length=length)
                    candidate["metadata"] = records
                except (FossilError, struct.error) as error:
                    candidate["metadata_error"] = str(error)
            yield candidate

    def carved_qid_candidates(self, qid, state_filter="free-closed"):
        for label in self.labels_iter():
            state = label["state"]
            closed = state != 255 and bool(state & 8)
            allocated = state != 255 and bool(state & 1)
            if not (state_filter == "all" or state_filter == "free-closed" and (state == 0 or closed)
                    or state_filter == "free" and state == 0 or state_filter == "closed" and closed
                    or state_filter == "allocated" and allocated):
                continue
            yield from self.carved_qid_block(qid, label)

    def carved_qid_block(self, qid, label):
        data = self.read_at(label["data_offset"], self.block_size)
        indexed_offsets = None
        if data[:4] in (b"\x56\x56\xfc\x79", b"\x56\x56\xfc\x7a"):
            try:
                list(unpack_meta(data))
                count = struct.unpack_from(">H", data, 10)[0]
                indexed_offsets = {struct.unpack_from(">H", data, 12 + index * 4)[0] for index in range(count)}
            except (FossilError, struct.error):
                pass
        start = 0
        while True:
            offset = data.find(b"\x1c\x4d\x90\x72", start)
            if offset < 0:
                break
            start = offset + 1
            try:
                record, length = unpack_dir(data[offset:], prefix_only=True)
            except (FossilError, struct.error):
                continue
            name = record["name"]
            if (record["qid"] != qid or not name or name in (".", "..")
                    or "/" in name or "\0" in name):
                continue
            record.pop("options", None)
            yield {"status": "unverified_metadata_candidate", "qid": qid,
                   "format_version": int.from_bytes(data[offset + 4:offset + 6], "big"),
                   "record": record, "label": label, "block_offset": offset,
                   "image_offset": label["data_offset"] + offset, "prefix_length": length,
                     "options_parsed": False,
                   "indexed_in_block": None if indexed_offsets is None else offset in indexed_offsets,
                   "block_sha256": hashlib.sha256(data).hexdigest()}

    def entry(self, data, generation=None, directory=None):
        stream = Stream.unpack(data)
        if not stream.flags & 1:
            raise FossilError("inactive stream entry")
        if generation is not None and stream.generation != generation:
            raise FossilError("stream generation mismatch")
        if directory is not None and bool(stream.flags & 2) != directory:
            raise FossilError("stream directory type mismatch")
        if (not 256 <= stream.data_size <= self.block_size
                or not 256 <= stream.pointer_size <= self.block_size
                or stream.pointer_size // 20 < 2):
            raise FossilError("invalid stream block sizes")
        if stream.size > stream.data_size * (stream.pointer_size // 20) ** stream.depth:
            raise FossilError("stream size exceeds pointer tree capacity")
        if stream.flags & 0x20 and not stream.tag:
            raise FossilError("local stream has no block tag")
        if stream.snapshot_epoch and not self.epoch_low <= stream.snapshot_epoch < self.epoch_high:
            raise FossilError(f"snapshot epoch {stream.snapshot_epoch} is outside the retained range")
        return stream

    def score_block(self, score, block_type, tag, trace=None):
        if score == ZERO_SCORE:
            if trace is not None:
                trace.append({"source": "sparse", "score": score.hex(), "block_type": block_type})
            return bytes(self.block_size)
        if score[:16] != bytes(16):
            if self.venti is None:
                self.venti = self.find_venti()
            if self.venti is None:
                raise FossilError(f"external Venti block unavailable: {score.hex()}")
            return self.venti.read(score, block_type, trace)
        address = int.from_bytes(score[16:], "big")
        data = self.block(address, block_type, tag, trace)
        if trace is not None:
            trace[-1]["score"] = score.hex()
        return data

    def find_venti(self):
        bases = [0]
        if self.length >= 512:
            mbr = self.read_at(0, 512)
            if mbr[510:512] == b"\x55\xaa":
                for entry in range(4):
                    partition = mbr[446 + entry * 16:462 + entry * 16]
                    if partition[4] == 0x39:
                        bases.append(struct.unpack_from("<I", partition, 8)[0] * 512)
        for base in bases:
            if base + 1024 > self.length:
                continue
            table = self.read_at(base + 512, 512)
            if not table.startswith(b"part "):
                continue
            partitions = {}
            try:
                for line in table.split(b"\0", 1)[0].decode("ascii").splitlines():
                    keyword, name, start, end = line.split()
                    start, end = int(start), int(end)
                    if keyword != "part" or start < 0 or end <= start or base + end * 512 > self.length:
                        raise ValueError("invalid partition bounds")
                    partitions[name] = (base + start * 512, (end - start) * 512)
            except (ValueError, UnicodeError):
                continue
            if partitions.get("fossil", (None,))[0] == self.offset and "arenas" in partitions:
                return Venti(self, *partitions["arenas"])
        return None

    def stream_block(self, stream, block_number, trace=None):
        if block_number < 0 or block_number * stream.data_size >= stream.size:
            raise FossilError("stream block outside file")
        if stream.in_snapshot and stream.flags & 0x80:
            raise FossilError("stream is marked not archived and is unavailable in snapshots")
        pointers = stream.pointer_size // 20
        score = stream.score
        base_type = 8 if stream.flags & 2 else 0
        for depth in range(stream.depth, 0, -1):
            if score == ZERO_SCORE:
                self.score_block(score, base_type + depth, stream.tag, trace)
                return bytes(stream.data_size)
            block = self.score_block(score, base_type + depth, stream.tag, trace)
            index = (block_number // pointers ** (depth - 1)) % pointers
            if trace is not None:
                trace[-1]["pointer_index"] = index
            score = block[index * 20:index * 20 + 20]
        return self.score_block(score, base_type, stream.tag, trace)[:stream.data_size]

    def child_stream(self, directory_stream, index, generation, directory):
        entries_per_block = directory_stream.data_size // ENTRY_SIZE
        block_number, slot = divmod(index, entries_per_block)
        if block_number * directory_stream.data_size + (slot + 1) * ENTRY_SIZE > directory_stream.size:
            raise FossilError("directory stream entry outside file")
        block = self.stream_block(directory_stream, block_number)
        child = self.entry(block[slot * ENTRY_SIZE:(slot + 1) * ENTRY_SIZE], generation, directory)
        child.in_snapshot = directory_stream.in_snapshot or bool(child.snapshot_epoch)
        return child

    def directory_records(self, metadata_stream):
        count = (metadata_stream.size + metadata_stream.data_size - 1) // metadata_stream.data_size
        for block_number in range(count):
            for record in unpack_meta(self.stream_block(metadata_stream, block_number)):
                name = record["name"]
                if not name or name in (".", "..") or "/" in name or "\0" in name:
                    raise FossilError("invalid directory entry name")
                yield record

    def open_child(self, directory_stream, record):
        is_dir = bool(record["mode"] & MODE_DIR)
        stream = self.child_stream(directory_stream, record["entry"], record["generation"], is_dir)
        meta = (self.child_stream(directory_stream, record["meta_entry"],
                                  record["meta_generation"], False) if is_dir else None)
        if record["mode"] & MODE_SNAPSHOT:
            stream.in_snapshot = True
            if meta is not None:
                meta.in_snapshot = True
        return record, stream, meta

    def children(self, directory_stream, metadata_stream):
        for record in self.directory_records(metadata_stream):
            yield self.open_child(directory_stream, record)

    def resolve(self, path):
        record, stream, meta = self.root_dir, self.root_data, self.root_meta
        for component in path.split("/"):
            if not component or component == ".":
                continue
            if component == "..":
                raise FossilError("parent path components are not supported")
            if not record["mode"] & MODE_DIR:
                raise FossilError("path component is not a directory")
            child = next((item for item in self.directory_records(meta) if item["name"] == component), None)
            if child is None:
                raise FossilError(f"path component not found: {component}")
            record, stream, meta = self.open_child(stream, child)
        return record, stream, meta

    def snapshots(self, path):
        record, stream, meta = self.resolve(path)
        if not record["mode"] & MODE_DIR:
            raise FossilError("snapshot search path is not a directory")

        def visit(current_path, current_record, current_stream, current_meta, ancestors):
            key = (current_stream.score, current_stream.tag, current_meta.score, current_meta.tag)
            if key in ancestors or len(ancestors) >= 512:
                yield {"path": current_path, "status": "unavailable", "error": "directory cycle or depth limit"}
                return
            if current_record["mode"] & MODE_SNAPSHOT:
                yield {"path": current_path, "status": "entry_readable", "qid": current_record["qid"],
                       "mtime": current_record["mtime"], "snapshot_epoch": current_stream.snapshot_epoch,
                       "metadata_snapshot_epoch": current_meta.snapshot_epoch}
                return
            try:
                records = list(self.directory_records(current_meta))
            except FossilError as error:
                yield {"path": current_path, "status": "unavailable", "error": str(error)}
                return
            for child in records:
                if not child["mode"] & MODE_DIR:
                    continue
                child_path = current_path.rstrip("/") + "/" + child["name"]
                try:
                    child_record, child_stream, child_meta = self.open_child(current_stream, child)
                except FossilError as error:
                    yield {"path": child_path, "status": "unavailable", "error": str(error),
                           "snapshot_marked": bool(child["mode"] & MODE_SNAPSHOT)}
                    continue
                yield from visit(child_path, child_record, child_stream, child_meta, ancestors | {key})

        yield from visit(path, record, stream, meta, frozenset())

    def describe(self, path, record, stream):
        result = dict(record)
        result.update(path=path, type="directory" if record["mode"] & MODE_DIR else "file",
                      size=stream.size, stream=asdict(stream))
        result["stream"]["score"] = stream.score.hex()
        return result

    def walk(self, path, record, stream, meta, ancestors=frozenset()):
        for current_path, current_record, current_stream, _ in self.walk_nodes(path, record, stream, meta, ancestors):
            yield self.describe(current_path, current_record, current_stream)

    def walk_nodes(self, path, record, stream, meta, ancestors=frozenset()):
        yield path, record, stream, meta
        if not record["mode"] & MODE_DIR:
            return
        key = (stream.score, stream.tag, meta.score, meta.tag)
        if key in ancestors:
            raise FossilError(f"directory cycle at {path}")
        if len(ancestors) >= 512:
            raise FossilError("directory nesting exceeds 512 levels")
        for child, child_stream, child_meta in self.children(stream, meta):
            child_path = path.rstrip("/") + "/" + child["name"]
            yield from self.walk_nodes(child_path, child, child_stream, child_meta, ancestors | {key})

    def find_qid(self, qid, path="/"):
        root = self.resolve(path)
        for current_path, record, stream, _ in self.walk_nodes(path, *root):
            if record["qid"] == qid:
                yield current_path, record, stream

    def verify(self, path):
        record, stream, meta = self.resolve(path)
        stack = [(path, record, stream, meta, frozenset())]
        while stack:
            current_path, current, source, metadata, ancestors = stack.pop()
            if ancestors is None:
                yield {"kind": "entry", "path": current_path, "qid": current["qid"],
                       "type": "directory" if current["mode"] & MODE_DIR else "file",
                       "status": "error", "issues": [{"stage": "open", "error": metadata}],
                       "warnings": [], "error": metadata}
                continue
            is_dir = bool(current["mode"] & MODE_DIR)
            result = {"kind": "entry", "path": current_path, "qid": current["qid"],
                      "type": "directory" if is_dir else "file", "status": "ok",
                      "issues": [], "warnings": []}
            key = None
            if is_dir:
                key = (source.score, source.tag, metadata.score, metadata.tag)
                if key in ancestors or len(ancestors) >= 512:
                    result["issues"].append({"stage": "directory", "error": "directory cycle or depth limit"})
            if not result["issues"]:
                streams = [("directory_entries" if is_dir else "file_data", source)]
                if is_dir:
                    streams.append(("directory_metadata", metadata))
                for stage, current_stream in streams:
                    if current_stream.in_snapshot and current_stream.flags & 0x80:
                        result["issues"].append({"stage": stage,
                                                 "error": "stream is marked not archived and is unavailable in snapshots"})
                        continue
                    blocks = (current_stream.size + current_stream.data_size - 1) // current_stream.data_size
                    for block_number in range(blocks):
                        trace = []
                        try:
                            self.stream_block(current_stream, block_number, trace)
                        except (FossilError, OSError, struct.error) as error:
                            result["issues"].append({"stage": stage, "block": block_number, "error": str(error)})
                            break
                        if any(item.get("arena_tail") for item in trace) and "venti_arena_tail" not in result["warnings"]:
                            result["warnings"].append("venti_arena_tail")
            children = []
            if is_dir and key is not None and not any(issue["stage"] == "directory" for issue in result["issues"]):
                try:
                    seen = set()
                    for child in self.directory_records(metadata):
                        if child["name"] in seen:
                            result["issues"].append({"stage": "directory_metadata",
                                                     "error": f"duplicate directory name: {child['name']!r}"})
                        seen.add(child["name"])
                        children.append(child)
                except (FossilError, OSError, struct.error) as error:
                    result["issues"].append({"stage": "directory_metadata", "error": str(error)})
            if result["issues"]:
                result["status"] = "error"
                result["error"] = result["issues"][0]["error"]
            elif result["warnings"]:
                result["status"] = "warning"
            yield result
            for child in reversed(children):
                child_path = current_path.rstrip("/") + "/" + child["name"]
                try:
                    child_record, child_stream, child_meta = self.open_child(source, child)
                    stack.append((child_path, child_record, child_stream, child_meta, ancestors | {key}))
                except (FossilError, OSError, struct.error) as error:
                    stack.append((child_path, child, None, str(error), None))

    def provenance(self, path, recursive=False):
        record, stream, meta = self.resolve(path)
        nodes = (self.walk_nodes(path, record, stream, meta) if recursive
                 else [(path, record, stream, meta)])
        for current_path, current, source, metadata in nodes:
            is_dir = bool(current["mode"] & MODE_DIR)
            streams = [("directory_entries" if is_dir else "file_data", source)]
            if is_dir:
                streams.append(("directory_metadata", metadata))
            for kind, current_stream in streams:
                identity = {"path": current_path, "qid": current["qid"], "stream": kind,
                            "stream_generation": current_stream.generation,
                            "snapshot_epoch": current_stream.snapshot_epoch,
                            "in_snapshot": current_stream.in_snapshot}
                count = (current_stream.size + current_stream.data_size - 1) // current_stream.data_size
                if not count:
                    yield {**identity, "status": "empty", "size": 0, "chain": []}
                for block_number in range(count):
                    offset = block_number * current_stream.data_size
                    trace = []
                    self.stream_block(current_stream, block_number, trace)
                    yield {**identity, "status": "readable", "size": current_stream.size,
                           "logical_block": block_number, "logical_offset": offset,
                           "length": min(current_stream.data_size, current_stream.size - offset),
                           "chain": trace}

    def compare(self, before_path, after_path):
        def inventory(path):
            record, stream, meta = self.resolve(path)
            result = {}
            base = path.rstrip("/")
            for current_path, current_record, current_stream, _ in self.walk_nodes(path, record, stream, meta):
                relative = current_path[len(base):].lstrip("/") if current_path != path else ""
                if relative in result:
                    raise FossilError(f"duplicate path in comparison: {current_path}")
                info = self.describe(current_path, current_record, current_stream)
                if info["type"] == "file":
                    digest = hashlib.sha256()
                    for data in self.chunks(current_stream):
                        digest.update(data)
                    info["sha256"] = digest.hexdigest()
                result[relative] = info
            return result

        before = inventory(before_path)
        after = inventory(after_path)
        metadata_fields = ("qid", "uid", "gid", "muid", "mtime", "mcount", "ctime", "atime", "mode", "options")
        for relative in sorted(before.keys() | after.keys()):
            old = before.get(relative)
            new = after.get(relative)
            if old is None:
                yield {"path": relative or ".", "change": "added", "before": None, "after": new}
            elif new is None:
                yield {"path": relative or ".", "change": "removed", "before": old, "after": None}
            else:
                changed = [field for field in metadata_fields if old[field] != new[field]]
                type_changed = old["type"] != new["type"]
                content_changed = (old["sha256"] != new["sha256"]
                                   if old["type"] == new["type"] == "file" else None)
                if changed or type_changed or content_changed:
                    yield {"path": relative or ".", "change": "modified", "type_changed": type_changed,
                           "content_changed": content_changed, "metadata_changed": changed,
                           "before": old, "after": new}

    def chunks(self, stream):
        remaining = stream.size
        block_number = 0
        while remaining:
            data = self.stream_block(stream, block_number)
            data = data[:remaining]
            yield data
            remaining -= len(data)
            block_number += 1

    def extract(self, stream, output):
        for data in self.chunks(stream):
            output.write(data)


def find_headers(image):
    image.seek(0, os.SEEK_END)
    length = image.tell()
    image.seek(0)
    overlap = b""
    position = 0
    while True:
        chunk = image.read(8 * 1024 * 1024)
        if not chunk:
            break
        data = overlap + chunk
        base = position - len(overlap)
        start = 0
        while True:
            index = data.find(HEADER_MAGIC, start)
            if index < 0:
                break
            header_at = base + index
            volume_at = header_at - HEADER_OFFSET
            if volume_at >= 0 and volume_at % 512 == 0:
                saved = image.tell()
                image.seek(header_at)
                header = image.read(24)
                image.seek(saved)
                if len(header) == 24:
                    magic, version, block_size, superblock, labels, blocks, end = struct.unpack(
                        ">IHHIIII", header
                    )
                    if (version == 1 and block_size >= 512 and block_size % 512 == 0
                            and 0 < superblock < labels < blocks < end
                            and volume_at + end * block_size <= length):
                        yield volume_at, block_size, superblock, labels, blocks, end
            start = index + 1
        overlap = data[-3:]
        position += len(chunk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="raw disk or partition image")
    parser.add_argument("--offset", type=lambda value: int(value, 0), default=0,
                        help="filesystem start in bytes (default: 0)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("scan", help="scan image for candidate Fossil headers")
    commands.add_parser("info", help="show filesystem information")
    command = commands.add_parser("snapshots", help="find snapshot-marked directories")
    command.add_argument("path", nargs="?", default="/", help="directory to search (default: /)")
    command = commands.add_parser("compare", help="compare two file or directory versions")
    command.add_argument("before", help="older file or directory path")
    command.add_argument("after", help="newer file or directory path")
    command = commands.add_parser("labels", help="list data block allocation labels")
    command.add_argument("--state", choices=["all", "free", "allocated", "closed", "bad"], default="all")
    command = commands.add_parser("deleted", help="scan free and closed blocks for candidate remnants")
    search = command.add_mutually_exclusive_group()
    search.add_argument("--text", help="search for UTF-8 text within each block")
    search.add_argument("--hex", help="search for hexadecimal bytes within each block")
    command = commands.add_parser("ls", help="list a directory or file")
    command.add_argument("path", nargs="?", default="/")
    formats = command.add_mutually_exclusive_group()
    formats.add_argument("-l", "--long", action="store_true", help="use long listing (default)")
    formats.add_argument("--json", action="store_true", help="emit JSON Lines instead")
    command = commands.add_parser("walk", help="recursively list a tree")
    command.add_argument("path", nargs="?", default="/")
    for name in ("tree", "bodyfile"):
        command = commands.add_parser(name, help="display a filesystem tree" if name == "tree" else "export a mactime bodyfile")
        command.add_argument("path", nargs="?", default="/")
        command.add_argument("--output", help="create a new output file instead of writing to stdout")
    command = commands.add_parser("stat", help="show file metadata")
    command.add_argument("path")
    command.add_argument("--json", action="store_true", help="emit complete metadata as JSON")
    command = commands.add_parser("extract", help="extract one file to a new output file")
    command.add_argument("path")
    command.add_argument("output")
    command = commands.add_parser("recover-qid", help="recover a reachable file by its stored QID")
    command.add_argument("qid", type=lambda value: int(value, 16) if value.lower().startswith("0x") else int(value))
    command.add_argument("output", help="new host output file")
    selection = command.add_mutually_exclusive_group()
    selection.add_argument("--path", help="select a specific matching Fossil path")
    selection.add_argument("--scope", default="/", help="search within this Fossil subtree (default: /)")
    selection.add_argument("--candidate", nargs=2, type=lambda value: int(value, 0), metavar=("BLOCK", "OFFSET"),
                           help="select a carved metadata record by data block and block offset")
    command.add_argument("--parent", help="candidate parent directory (required with --candidate)")
    command = commands.add_parser("carve-qid", help="scan local data blocks for QID metadata remnants")
    command.add_argument("qid", type=lambda value: int(value, 16) if value.lower().startswith("0x") else int(value))
    command.add_argument("--state", choices=["free-closed", "free", "closed", "allocated", "all"],
                         default="free-closed", help="blocks to scan (default: free-closed)")
    command.add_argument("--output", help="create a new JSON Lines output file")
    command = commands.add_parser("find-qid", help="find reachable entries by stored QID")
    command.add_argument("qid", type=lambda value: int(value, 16) if value.lower().startswith("0x") else int(value))
    command.add_argument("--scope", default="/", help="search within this Fossil subtree (default: /)")
    command.add_argument("--output", help="create a new JSON Lines output file")
    command = commands.add_parser("cat", help="write file contents to standard output")
    command.add_argument("path")
    command = commands.add_parser("hash", help="calculate SHA-256 of a file")
    command.add_argument("path")
    command = commands.add_parser("provenance", help="trace file or directory stream blocks")
    command.add_argument("path", nargs="?", default="/")
    command.add_argument("--recursive", action="store_true", help="include descendants")
    command.add_argument("--output", help="create a new JSON Lines output file")
    command = commands.add_parser("verify", help="check reachable filesystem streams")
    command.add_argument("path", nargs="?", default="/")
    command.add_argument("--output", help="create a new JSON Lines output file")
    for name in ("label", "block"):
        command = commands.add_parser(name, help="inspect a block label" if name == "label" else "extract a raw data block")
        command.add_argument("address", type=lambda value: int(value, 0), help="data block address")
        if name == "block":
            command.add_argument("output")
    args = parser.parse_args()
    try:
        with open(args.image, "rb") as image:
            if args.command == "scan":
                found = False
                for offset, block_size, superblock, labels, blocks, end in find_headers(image):
                    found = True
                    print(f"Fossil candidate: offset={offset} block_size={block_size} "
                          f"super={superblock} labels={labels} data={blocks} end={end}")
                if not found:
                    raise FossilError("no valid Fossil header candidates found")
                return 0
            fs = Fossil(image, args.offset, load_root=args.command not in ("deleted", "carve-qid"))
            if args.command == "info":
                print(json.dumps({"offset": fs.offset, "name": fs.name, "block_size": fs.block_size,
                                  "superblock": fs.superblock, "label_start": fs.labels,
                                  "data_start": fs.data, "end": fs.end, "active_root": fs.active,
                                  "epoch_low": fs.epoch_low, "epoch_high": fs.epoch_high,
                                  "next_qid": fs.qid}, indent=2, ensure_ascii=True))
            elif args.command == "snapshots":
                incomplete = False
                for snapshot in fs.snapshots(args.path):
                    print(json.dumps(snapshot, ensure_ascii=True))
                    if snapshot["status"] == "unavailable":
                        incomplete = True
                if incomplete:
                    print("error: snapshot discovery incomplete; see unavailable entries", file=sys.stderr)
                    return 1
            elif args.command == "compare":
                for difference in fs.compare(args.before, args.after):
                    print(json.dumps(difference, ensure_ascii=True))
            elif args.command == "labels":
                for label in fs.labels_iter():
                    state = label["state"]
                    matches = (args.state == "all" or args.state == "free" and state == 0
                               or args.state == "bad" and state == 255
                               or args.state == "closed" and state != 255 and bool(state & 8)
                               or args.state == "allocated" and state != 255 and bool(state & 1))
                    if matches:
                        print(json.dumps(label))
            elif args.command == "deleted":
                pattern = None
                if args.text is not None:
                    pattern = args.text.encode("utf-8")
                elif args.hex is not None:
                    try:
                        pattern = bytes.fromhex(args.hex)
                    except ValueError as error:
                        raise FossilError("invalid hexadecimal search pattern") from error
                for candidate in fs.deleted_candidates(pattern):
                    print(json.dumps(candidate, ensure_ascii=True))
            elif args.command == "provenance":
                destination = (open(args.output, "x", encoding="ascii", newline="\n")
                               if args.output else contextlib.nullcontext(sys.stdout))
                with destination as output:
                    for item in fs.provenance(args.path, args.recursive):
                        print(json.dumps(item, ensure_ascii=True), file=output)
            elif args.command == "verify":
                destination = (open(args.output, "x", encoding="ascii", newline="\n")
                               if args.output else contextlib.nullcontext(sys.stdout))
                checked = errors = warnings = 0
                with destination as output:
                    for item in fs.verify(args.path):
                        checked += 1
                        errors += item["status"] == "error"
                        warnings += bool(item["warnings"])
                        print(json.dumps(item, ensure_ascii=True), file=output)
                    print(json.dumps({"kind": "summary", "path": args.path,
                                      "status": "incomplete" if errors else "warnings" if warnings else "ok",
                                      "checked": checked, "errors": errors, "warnings": warnings}), file=output)
                if errors:
                    return 1
            elif args.command == "recover-qid":
                if not 0 <= args.qid <= 0xFFFFFFFFFFFFFFFF:
                    raise FossilError("QID must be an unsigned 64-bit integer")
                candidate = None
                parent_info = None
                if args.candidate is not None:
                    if args.parent is None:
                        raise FossilError("--candidate requires an explicit --parent")
                    address, block_offset = args.candidate
                    label = fs.label(address)
                    candidate = next((item for item in fs.carved_qid_block(args.qid, label)
                                      if item["block_offset"] == block_offset), None)
                    if candidate is None:
                        raise FossilError("no matching carved QID record at the selected location")
                    if candidate["format_version"] != 9:
                        raise FossilError("carved recovery supports version 9 metadata only")
                    record = candidate["record"]
                    if record["mode"] & MODE_DIR:
                        raise FossilError("cannot recover a directory as a file")
                    parent_record, parent_source, parent_metadata = fs.resolve(args.parent)
                    if not parent_record["mode"] & MODE_DIR:
                        raise FossilError("candidate parent is not a directory")
                    for existing in fs.directory_records(parent_metadata):
                        if (existing["entry"] == record["entry"]
                                and (existing["qid"], existing["name"], existing["generation"])
                                != (record["qid"], record["name"], record["generation"])):
                            raise FossilError("candidate entry conflicts with a reachable directory entry")
                    source = fs.child_stream(parent_source, record["entry"], record["generation"], False)
                    selected_path = None
                    parent_info = {"path": args.parent, "qid": parent_record["qid"],
                                   "association": "unverified_user_selected"}
                elif args.parent is not None:
                    raise FossilError("--parent requires --candidate")
                elif args.path is not None:
                    record, source, _ = fs.resolve(args.path)
                    if record["qid"] != args.qid:
                        raise FossilError("selected path does not match the requested QID")
                    selected_path = args.path
                else:
                    matches = list(fs.find_qid(args.qid, args.scope))
                    if not matches:
                        raise FossilError(f"no reachable entry with QID {args.qid} in {args.scope}")
                    if len(matches) != 1:
                        paths = ", ".join(json.dumps(match[0], ensure_ascii=True) for match in matches)
                        raise FossilError(f"ambiguous QID {args.qid}; select --path from: {paths}")
                    selected_path, record, source = matches[0]
                if record["mode"] & MODE_DIR:
                    raise FossilError("cannot recover a directory as a file")
                digest = hashlib.sha256()
                if candidate is not None:
                    print("warning: carved record and selected parent association are unverified", file=sys.stderr)
                with open(args.output, "xb") as output:
                    for data in fs.chunks(source):
                        output.write(data)
                        digest.update(data)
                report = {"status": "unverified_candidate" if candidate else "recovered",
                          "source": "carved_metadata" if candidate else "reachable", "qid": args.qid,
                          "path": selected_path, "size": source.size, "sha256": digest.hexdigest()}
                if candidate is not None:
                    report.update(candidate=candidate, parent=parent_info)
                print(json.dumps(report, ensure_ascii=True))
            elif args.command == "carve-qid":
                if not 0 <= args.qid <= 0xFFFFFFFFFFFFFFFF:
                    raise FossilError("QID must be an unsigned 64-bit integer")
                destination = (open(args.output, "x", encoding="ascii", newline="\n")
                               if args.output else contextlib.nullcontext(sys.stdout))
                with destination as output:
                    for candidate in fs.carved_qid_candidates(args.qid, args.state):
                        print(json.dumps(candidate, ensure_ascii=True), file=output)
            elif args.command == "find-qid":
                if not 0 <= args.qid <= 0xFFFFFFFFFFFFFFFF:
                    raise FossilError("QID must be an unsigned 64-bit integer")
                destination = (open(args.output, "x", encoding="ascii", newline="\n")
                               if args.output else contextlib.nullcontext(sys.stdout))
                with destination as output:
                    for path, record, source in fs.find_qid(args.qid, args.scope):
                        print(json.dumps(fs.describe(path, record, source), ensure_ascii=True), file=output)
            elif args.command in ("ls", "stat", "walk", "tree", "bodyfile", "extract", "cat", "hash"):
                record, stream, meta = fs.resolve(args.path)
                if args.command == "stat":
                    if args.json:
                        print(json.dumps(fs.describe(args.path, record, stream), indent=2, ensure_ascii=True))
                    else:
                        print(stat_listing(args.path, record, stream))
                elif args.command == "ls":
                    children = (fs.children(stream, meta) if record["mode"] & MODE_DIR
                                else [(record, stream, meta)])
                    color = not args.json and use_color(sys.stdout)
                    if not args.json:
                        children = sorted(children, key=lambda item: item[0]["name"].encode("utf-8", "surrogateescape"))
                    for child, child_stream, _ in children:
                        if args.json:
                            path = (args.path.rstrip("/") + "/" + child["name"]
                                    if record["mode"] & MODE_DIR else args.path)
                            print(json.dumps(fs.describe(path, child, child_stream), ensure_ascii=True))
                        else:
                            print(long_listing(child, child_stream, color))
                elif args.command == "walk":
                    for item in fs.walk(args.path, record, stream, meta):
                        print(json.dumps(item, ensure_ascii=True))
                elif args.command in ("tree", "bodyfile"):
                    destination = (open(args.output, "x", encoding="ascii", newline="\n")
                                   if args.output else contextlib.nullcontext(sys.stdout))
                    with destination as output:
                        for path, current, source, _ in fs.walk_nodes(args.path, record, stream, meta):
                            if args.command == "tree":
                                if path == args.path:
                                    line = json.dumps(path, ensure_ascii=True)
                                else:
                                    relative = path[len(args.path.rstrip("/")):].strip("/")
                                    depth = relative.count("/") + 1
                                    line = "|  " * (depth - 1) + "+- " + json.dumps(current["name"], ensure_ascii=True)
                            else:
                                line = bodyfile_line(path, current, source)
                            print(line, file=output)
                elif args.command == "hash":
                    if record["mode"] & MODE_DIR:
                        raise FossilError("cannot hash a directory")
                    digest = hashlib.sha256()
                    for data in fs.chunks(stream):
                        digest.update(data)
                    print(json.dumps({"path": args.path, "size": stream.size,
                                      "sha256": digest.hexdigest()}, ensure_ascii=True))
                elif args.command == "cat":
                    if record["mode"] & MODE_DIR:
                        raise FossilError("cannot cat a directory")
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
                    fs.extract(stream, sys.stdout.buffer)
                else:
                    if record["mode"] & MODE_DIR:
                        raise FossilError("cannot extract a directory")
                    with open(args.output, "xb") as output:
                        fs.extract(stream, output)
            elif args.command == "label":
                print(json.dumps(fs.label(args.address), indent=2))
            elif args.command == "block":
                data = fs.raw_block(args.address)
                with open(args.output, "xb") as output:
                    output.write(data)
    except (OSError, FossilError, struct.error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())