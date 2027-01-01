"""Fuzz target for CPython's compression.zstd / _zstd module.

Designed for python/library-fuzzers (driven by fuzzer.cpp, which invokes
FuzzerRunOne(data: bytes)). The first byte selects among three sub-harnesses:
  0: incremental ZstdDecompressor streaming, max_length, invariants, recovery
  1: ZstdDecompressor with fuzzer-supplied ZstdDict modes and dict reuse
  2: ZstdCompressor options, dicts, pledged input sizes, flush modes, round-trip
"""

from compression import zstd

MAX_STREAM_INPUT_SIZE = 0x10000
MAX_STREAM_OUTPUT_SIZE = 0x100000
MAX_STREAM_STEPS = 128

MAX_DICT_INPUT_SIZE = 0x10000
MAX_DICT_OUTPUT_SIZE = 0x100000
MAX_DICT_STEPS = 64

MAX_COMPRESS_INPUT_SIZE = 0x4000
MAX_COMPRESS_STEPS = 32
ZSTD_DICT_MAGIC = b"\x37\xa4\x30\xec"


def _decode_max_length(code: int) -> int:
    sel = code & 0x07
    if sel == 0:
        return -1
    if sel == 1:
        return 0
    if sel == 2:
        return 1
    if sel == 3:
        return (code >> 3) + 1
    if sel == 4:
        return ((code >> 3) + 1) * 16
    if sel == 5:
        return ((code >> 3) + 1) * 128
    if sel == 6:
        return ((code >> 3) + 1) * 1024
    return -1


def _fuzz_decompress_stream(data: bytes) -> None:
    size = len(data)
    if size < 4 or size > MAX_STREAM_INPUT_SIZE:
        return

    # Cap window_log_max to [10, 18] (1 KiB..256 KiB) to prevent OOM.
    window_log_max = 10 + (data[0] % 9)
    num_steps = (data[1] % 32) + 1
    header_len = 2 + num_steps * 2
    if header_len >= size:
        num_steps = (size - 2) // 3
        if num_steps == 0:
            num_steps = 1
        elif num_steps > 32:
            num_steps = 32
        header_len = 2 + num_steps * 2
        if header_len > size:
            return

    plan = data[2:header_len]
    payload = data[header_len:]
    payload_len = len(payload)

    # Probe frame header metadata to exercise get_frame_info / get_frame_size
    # and decide whether unlimited max_length=-1 is safe against zip-bombs.
    allow_unlimited_ml = False
    try:
        finfo = zstd.get_frame_info(payload)
    except zstd.ZstdError:
        pass
    else:
        if (
            finfo.decompressed_size is not None
            and finfo.decompressed_size <= MAX_STREAM_OUTPUT_SIZE
        ):
            allow_unlimited_ml = True

    try:
        zstd.get_frame_size(payload)
    except zstd.ZstdError:
        pass

    options = {zstd.DecompressionParameter.window_log_max: window_log_max}
    try:
        decomp = zstd.ZstdDecompressor(options=options)
    except (zstd.ZstdError, ValueError):
        return

    # Check initial invariants.
    assert decomp.eof is False
    assert decomp.needs_input is True
    assert isinstance(decomp.unused_data, bytes)
    assert len(decomp.unused_data) == 0

    offset = 0
    session_start = 0
    total_output = 0
    step_idx = 0
    total_calls = 0
    saw_eof = False

    while total_calls < MAX_STREAM_STEPS:
        chunk_code = plan[(step_idx % num_steps) * 2]
        ml_code = plan[(step_idx % num_steps) * 2 + 1]
        step_idx += 1
        total_calls += 1

        max_length = _decode_max_length(ml_code)
        if max_length < 0:
            if not allow_unlimited_ml or session_start != 0 or total_output > 0:
                rem_out = MAX_STREAM_OUTPUT_SIZE - total_output
                if rem_out <= 0:
                    break
                max_length = rem_out
        elif max_length > MAX_STREAM_OUTPUT_SIZE - total_output:
            max_length = MAX_STREAM_OUTPUT_SIZE - total_output

        remaining = payload_len - offset
        mode_bits = chunk_code & 0x03
        if mode_bits == 0:
            # Exercise empty-chunk drain path (including when needs_input is False).
            chunk_len = 0
        elif remaining == 0:
            chunk_len = 0
        elif mode_bits == 1:
            chunk_len = 1
        elif mode_bits == 2:
            chunk_len = min((chunk_code >> 2) + 1, remaining)
        else:
            chunk_len = min(((chunk_code >> 2) + 1) * 16, remaining)

        chunk = payload[offset : offset + chunk_len]
        try:
            out = decomp.decompress(chunk, max_length)
        except zstd.ZstdError:
            # Expected on malformed input; verify session reset invariants
            # and keep reusing the same ZstdDecompressor instance.
            offset += chunk_len
            session_start = offset
            saw_eof = False

            assert decomp.eof is False
            assert decomp.needs_input is True
            assert isinstance(decomp.unused_data, bytes)
            assert len(decomp.unused_data) == 0

            if offset >= payload_len:
                try:
                    decomp.decompress(payload[:16], 256)
                except zstd.ZstdError:
                    pass
                break
            continue
        except EOFError:
            assert saw_eof
            assert decomp.eof is True
            break
        except MemoryError:
            break

        assert isinstance(out, bytes)
        if max_length >= 0:
            assert len(out) <= max_length
        total_output += len(out)
        offset += chunk_len

        eof = decomp.eof
        needs_input = decomp.needs_input
        unused = decomp.unused_data
        assert isinstance(eof, bool)
        assert isinstance(needs_input, bool)
        assert isinstance(unused, bytes)

        if eof:
            saw_eof = True
            assert needs_input is False
            fed_in_session = offset - session_start
            assert len(unused) <= fed_in_session
            if unused:
                assert unused == payload[offset - len(unused) : offset]
            # Read unused_data a second time to check cached value consistency.
            assert decomp.unused_data == unused

            # Next call on eof must raise EOFError.
            try:
                decomp.decompress(b"", 16)
            except EOFError:
                pass
            else:
                raise AssertionError("expected EOFError after eof")
            break
        else:
            assert len(unused) == 0

        if total_output >= MAX_STREAM_OUTPUT_SIZE:
            break
        if offset >= payload_len and needs_input:
            break


def _run_dict_decompressor(
    dict_arg: object,
    options: dict[int, int],
    payload: bytes,
    chunk_cfg: int,
    ml_cfg: int,
) -> None:
    try:
        decomp = zstd.ZstdDecompressor(zstd_dict=dict_arg, options=options)
    except (zstd.ZstdError, ValueError, MemoryError):
        return

    step_size = (chunk_cfg & 0x3F) + 1
    if chunk_cfg & 0x40:
        step_size *= 8

    ml_sel = ml_cfg & 0x03
    if ml_sel == 0:
        base_ml = MAX_DICT_OUTPUT_SIZE
    elif ml_sel == 1:
        base_ml = 0
    elif ml_sel == 2:
        base_ml = (ml_cfg >> 2) + 1
    else:
        base_ml = ((ml_cfg >> 2) + 1) * 64

    payload_len = len(payload)
    offset = 0
    total_output = 0

    for step in range(MAX_DICT_STEPS):
        remaining = payload_len - offset
        if (step & 0x03) == 1 and (chunk_cfg & 0x80):
            chunk_len = 0
        elif remaining == 0:
            chunk_len = 0
        else:
            chunk_len = min(remaining, step_size)

        ml = base_ml
        if step > 0 and ml == 0:
            ml = 32
        if ml > MAX_DICT_OUTPUT_SIZE - total_output:
            ml = MAX_DICT_OUTPUT_SIZE - total_output

        chunk = payload[offset : offset + chunk_len]
        try:
            out = decomp.decompress(chunk, ml)
        except zstd.ZstdError:
            offset += chunk_len
            assert decomp.eof is False
            assert decomp.needs_input is True
            assert isinstance(decomp.unused_data, bytes)
            assert len(decomp.unused_data) == 0
            if offset >= payload_len:
                break
            continue
        except (EOFError, MemoryError):
            break

        assert isinstance(out, bytes)
        if ml >= 0:
            assert len(out) <= ml
        total_output += len(out)
        offset += chunk_len

        eof = decomp.eof
        needs_input = decomp.needs_input
        unused = decomp.unused_data
        assert isinstance(eof, bool)
        assert isinstance(needs_input, bool)
        assert isinstance(unused, bytes)

        if eof:
            assert needs_input is False
            break
        assert len(unused) == 0
        if total_output >= MAX_DICT_OUTPUT_SIZE:
            break
        if offset >= payload_len and needs_input:
            break


def _fuzz_decompress_dict(data: bytes) -> None:
    size = len(data)
    if size < 6 or size > MAX_DICT_INPUT_SIZE:
        return

    flags = data[0]
    chunk_cfg = data[1]
    ml_cfg = data[2]
    window_log_max = 10 + (data[3] % 9)
    raw_dict_len = data[4] | (data[5] << 8)

    rest = data[6:]
    dict_len = min(raw_dict_len, len(rest))
    dict_buf = rest[:dict_len]
    payload = rest[dict_len:]

    is_raw = (flags & 0x01) != 0
    dict_mode = (flags >> 1) & 0x03
    reuse_dict = (flags & 0x08) != 0

    try:
        zd = zstd.ZstdDict(dict_buf, is_raw=is_raw)
    except (ValueError, MemoryError):
        return

    # Exercise ZstdDict properties and invariants.
    assert len(zd) == dict_len
    assert isinstance(zd.dict_content, bytes)
    assert zd.dict_content == dict_buf
    _ = zd.dict_id
    _ = repr(zd)

    if dict_mode == 0:
        dict_arg: object = zd
    elif dict_mode == 1:
        dict_arg = zd.as_digested_dict
    elif dict_mode == 2:
        dict_arg = zd.as_undigested_dict
    else:
        dict_arg = zd.as_prefix

    options = {zstd.DecompressionParameter.window_log_max: window_log_max}
    _run_dict_decompressor(dict_arg, options, payload, chunk_cfg, ml_cfg)
    if reuse_dict:
        # Second decompressor reusing the same ZstdDict exercises cached DDict reuse.
        _run_dict_decompressor(
            dict_arg,
            options,
            payload,
            chunk_cfg ^ 0x81,
            ml_cfg ^ 0x02,
        )


def _verify_frame(
    compressed: bytes,
    expected_plain: bytes,
    dict_arg: object,
    read_max_len: int,
) -> None:
    if dict_arg is not None:
        decomp = zstd.ZstdDecompressor(zstd_dict=dict_arg)
    else:
        decomp = zstd.ZstdDecompressor()

    parts: list[bytes] = []
    total = len(compressed)
    pos = 0

    while True:
        take = min(total - pos, 64)
        chunk = compressed[pos : pos + take]
        pos += take

        out = decomp.decompress(chunk, read_max_len)
        parts.append(out)

        if decomp.eof:
            assert decomp.unused_data == b""
            assert pos == total
            break
        if pos >= total and decomp.needs_input:
            raise AssertionError("truncated frame during round-trip verification")

    assert b"".join(parts) == expected_plain


def _fuzz_compress_roundtrip(data: bytes) -> None:
    size = len(data)
    if size < 8 or size > MAX_COMPRESS_INPUT_SIZE:
        return

    cfg0 = data[0]
    cfg1 = data[1]
    dict_cfg = data[2]
    pledge_cfg = data[3]
    dict_len = data[4] & 0x7F
    num_ops = (data[5] % 16) + 1
    read_max_len = -1 if (data[6] & 0x01) else ((data[6] >> 1) + 1)

    header_len = 7 + num_ops * 2
    if header_len > size:
        return

    ops = data[7:header_len]
    rest = data[header_len:]
    rest_len = len(rest)

    use_dict = (dict_cfg & 0x03) != 0 and rest_len >= 8
    if not use_dict:
        dict_len = 0
    else:
        if dict_len < 8:
            dict_len = 8
        if dict_len > rest_len:
            dict_len = rest_len

    dict_buf = rest[:dict_len]
    payload = rest[dict_len:]
    payload_len = len(payload)

    comp_dict_arg: object = None
    decomp_dict_arg: object = None
    dict_is_prefix = False
    late_dict_error_possible = False

    if use_dict:
        try:
            zd = zstd.ZstdDict(dict_buf, is_raw=True)
        except (ValueError, MemoryError):
            return
        dmode = dict_cfg & 0x03
        if dmode == 1:
            comp_dict_arg = zd.as_digested_dict
            decomp_dict_arg = zd
        elif dmode == 2:
            comp_dict_arg = zd.as_undigested_dict
            decomp_dict_arg = zd
            # Undigested dicts with the zstd magic are parsed on first compress/flush.
            late_dict_error_possible = dict_buf.startswith(ZSTD_DICT_MAGIC)
        else:
            comp_dict_arg = zd.as_prefix
            decomp_dict_arg = zd.as_prefix
            dict_is_prefix = True

    kwargs: dict[str, object] = {}
    if cfg0 & 0x01:
        kwargs["level"] = -3 + (cfg1 % 10)
    else:
        kwargs["options"] = {
            zstd.CompressionParameter.compression_level: -3 + (cfg1 % 10),
            zstd.CompressionParameter.window_log: 10 + ((cfg0 >> 1) % 6),
            zstd.CompressionParameter.checksum_flag: (cfg0 >> 4) & 1,
            zstd.CompressionParameter.content_size_flag: (cfg0 >> 5) & 1,
            zstd.CompressionParameter.dict_id_flag: (cfg0 >> 6) & 1,
            zstd.CompressionParameter.strategy: 1 + ((cfg1 >> 4) % 5),
        }

    if comp_dict_arg is not None:
        kwargs["zstd_dict"] = comp_dict_arg

    try:
        comp = zstd.ZstdCompressor(**kwargs)
    except (zstd.ZstdError, ValueError):
        return

    mode_continue = zstd.ZstdCompressor.CONTINUE
    mode_flush_block = zstd.ZstdCompressor.FLUSH_BLOCK
    mode_flush_frame = zstd.ZstdCompressor.FLUSH_FRAME

    assert comp.last_mode == mode_flush_frame

    # Optionally exercise set_pledged_input_size before the first frame.
    pledge_mismatch_possible = False
    pledge_sel = pledge_cfg & 0x03
    if pledge_sel == 1:
        comp.set_pledged_input_size(None)
    elif pledge_sel == 2:
        try:
            comp.set_pledged_input_size(pledge_cfg >> 2)
        except (zstd.ZstdError, ValueError):
            pass
        else:
            pledge_mismatch_possible = True

    frame_plain_parts: list[bytes] = []
    frame_comp_parts: list[bytes] = []
    offset = 0
    frame_index = 0
    frame_started = False

    for i in range(min(num_ops, MAX_COMPRESS_STEPS)):
        op_kind = ops[i * 2]
        op_len = ops[i * 2 + 1]
        kind_bits = op_kind & 0x07

        if kind_bits == 0:
            fmode = mode_flush_frame if (op_kind & 0x08) else mode_flush_block
            try:
                out = comp.flush(fmode)
            except zstd.ZstdError:
                if late_dict_error_possible:
                    assert comp.last_mode == mode_flush_frame
                    return
                if not pledge_mismatch_possible:
                    raise
                assert comp.last_mode == mode_flush_frame
                frame_plain_parts.clear()
                frame_comp_parts.clear()
                frame_started = False
                pledge_mismatch_possible = False
                frame_index += 1
                continue

            late_dict_error_possible = False
            assert comp.last_mode == fmode
            frame_comp_parts.append(out)
            frame_started = True

            if fmode == mode_flush_frame:
                d_arg = (
                    None if (dict_is_prefix and frame_index > 0) else decomp_dict_arg
                )
                _verify_frame(
                    b"".join(frame_comp_parts),
                    b"".join(frame_plain_parts),
                    d_arg,
                    read_max_len,
                )
                frame_plain_parts.clear()
                frame_comp_parts.clear()
                frame_started = False
                pledge_mismatch_possible = False
                frame_index += 1
        elif kind_bits == 1 and comp.last_mode != mode_flush_frame:
            # Verify set_pledged_input_size raises ValueError mid-frame.
            try:
                comp.set_pledged_input_size(0)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "expected ValueError for mid-frame set_pledged_input_size"
                )
        else:
            cmode_sel = (op_kind >> 3) % 3
            if cmode_sel == 0:
                cmode = mode_continue
            elif cmode_sel == 1:
                cmode = mode_flush_block
            else:
                cmode = mode_flush_frame

            rem = payload_len - offset
            clen = min(op_len, rem)
            chunk = payload[offset : offset + clen]
            offset += clen

            try:
                out = comp.compress(chunk, cmode)
            except zstd.ZstdError:
                if late_dict_error_possible:
                    assert comp.last_mode == mode_flush_frame
                    return
                if not pledge_mismatch_possible:
                    raise
                assert comp.last_mode == mode_flush_frame
                frame_plain_parts.clear()
                frame_comp_parts.clear()
                frame_started = False
                pledge_mismatch_possible = False
                frame_index += 1
                continue

            late_dict_error_possible = False
            assert comp.last_mode == cmode
            frame_plain_parts.append(chunk)
            frame_comp_parts.append(out)
            frame_started = True

            if cmode == mode_flush_frame:
                d_arg = (
                    None if (dict_is_prefix and frame_index > 0) else decomp_dict_arg
                )
                _verify_frame(
                    b"".join(frame_comp_parts),
                    b"".join(frame_plain_parts),
                    d_arg,
                    read_max_len,
                )
                frame_plain_parts.clear()
                frame_comp_parts.clear()
                frame_started = False
                pledge_mismatch_possible = False
                frame_index += 1

    # Finish any open frame (or remaining payload) and verify round-trip.
    if offset < payload_len or frame_started:
        tail = payload[offset:]
        try:
            out = comp.compress(tail, mode_flush_frame)
        except zstd.ZstdError:
            if late_dict_error_possible:
                assert comp.last_mode == mode_flush_frame
                return
            if not pledge_mismatch_possible:
                raise
        else:
            assert comp.last_mode == mode_flush_frame
            frame_plain_parts.append(tail)
            frame_comp_parts.append(out)
            d_arg = None if (dict_is_prefix and frame_index > 0) else decomp_dict_arg
            _verify_frame(
                b"".join(frame_comp_parts),
                b"".join(frame_plain_parts),
                d_arg,
                read_max_len,
            )


def FuzzerRunOne(data: bytes) -> None:
    """Entry point called by python/library-fuzzers fuzzer.cpp."""
    if not data:
        return
    mode = data[0] % 3
    payload = data[1:]
    if mode == 0:
        _fuzz_decompress_stream(payload)
    elif mode == 1:
        _fuzz_decompress_dict(payload)
    else:
        _fuzz_compress_roundtrip(payload)
