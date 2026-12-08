#!/usr/bin/env python3
"""Bounded adapter for unmodified, checksum-pinned AOSP signature verification.

Input/output is JSON over pipes. This adapter never signs, changes an image file,
follows partitions, or returns public-key bytes. AOSP uses OpenSSL with the
embedded RSA modulus and exponent 65537; this is not a device trust decision.
"""

import argparse
import base64
import contextlib
import hashlib
import io
import json
import struct
import sys
import types

TOOL_SHA256 = '1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281'
MAX_BLOB = 2 * 1024 * 1024
MAX_REQUEST = 16 * 1024 * 1024


class MetadataError(ValueError):
    pass


def validate_blob(avb, blob):
    if not 256 <= len(blob) <= MAX_BLOB:
        raise MetadataError('Incomplete or oversized vbmeta')
    try:
        header = avb.AvbVBMetaHeader(blob[:256])
        _, algorithm = avb.lookup_algorithm_by_type(header.algorithm_type)
    except (avb.AvbError, struct.error, UnicodeError) as error:
        raise MetadataError('Invalid AVB header or algorithm') from error
    auth = header.authentication_data_block_size
    aux = header.auxiliary_data_block_size
    if (header.required_libavb_version_major != 1
            or header.required_libavb_version_minor > 2
            or blob[175] != 0 or any(blob[176:256])
            or auth % 64 or aux % 64 or len(blob) != 256 + auth + aux):
        raise MetadataError('Invalid AVB version, reserved header or block sizes')
    groups = [
        (auth, [(header.hash_offset, header.hash_size),
                (header.signature_offset, header.signature_size)]),
        (aux, [(header.public_key_offset, header.public_key_size),
               (header.public_key_metadata_offset, header.public_key_metadata_size),
               (header.descriptors_offset, header.descriptors_size)]),
    ]
    for limit, ranges in groups:
        for offset, size in ranges:
            if offset > limit or size > limit - offset:
                raise MetadataError('Out-of-range AVB field')
        active = sorted((offset, size) for offset, size in ranges if size)
        if any(active[i][0] < active[i - 1][0] + active[i - 1][1]
               for i in range(1, len(active))):
            raise MetadataError('Overlapping AVB fields')
    if (header.hash_size != algorithm.hash_num_bytes
            or header.signature_size != algorithm.signature_num_bytes
            or header.public_key_size != algorithm.public_key_num_bytes):
        raise MetadataError('Algorithm and authentication sizes differ')
    if not algorithm.hash_name:
        if auth or header.public_key_metadata_size:
            raise MetadataError('Unsigned NONE has authentication material')
    else:
        key_offset = 256 + auth + header.public_key_offset
        key = blob[key_offset:key_offset + header.public_key_size]
        bits = struct.unpack('!I', key[:4])[0]
        if (bits != algorithm.signature_num_bytes * 8 or len(key) != 8 + bits // 4
                or not key[8] & 0x80 or not key[8 + bits // 8 - 1] & 1):
            raise MetadataError('Invalid AVB RSA key size or modulus')
    if header.descriptors_offset % 8 or header.descriptors_size % 8:
        raise MetadataError('Misaligned AVB descriptors')
    offset = 256 + auth + header.descriptors_offset
    end = offset + header.descriptors_size
    while offset < end:
        if end - offset < 16:
            raise MetadataError('Truncated descriptor header')
        _, following = struct.unpack('!QQ', blob[offset:offset + 16])
        if following % 8 or following > end - offset - 16:
            raise MetadataError('Out-of-range descriptor payload')
        offset += 16 + following
    return header, algorithm


def verify(avb, item):
    result = {'id': item['id'], 'signed': False, 'digestMatches': None,
              'embeddedKeySignatureVerified': False, 'referenceVerifierCalled': False}
    try:
        blob = base64.b64decode(item['blob'], validate=True)
        header, algorithm = validate_blob(avb, blob)
    except (MetadataError, ValueError) as error:
        return dict(result, status='invalid-metadata', reason=str(error))
    # AOSP returns True for NONE. Do not call it or label NONE a valid signature.
    if not algorithm.hash_name:
        return dict(result, status='unsigned-NONE')
    result['signed'] = True
    aux_offset = 256 + header.authentication_data_block_size
    digest = hashlib.new(algorithm.hash_name, blob[:256] + blob[aux_offset:]).digest()
    stored_offset = 256 + header.hash_offset
    result['digestMatches'] = digest == blob[stored_offset:stored_offset + header.hash_size]
    result['referenceVerifierCalled'] = True
    try:
        # No local RSA implementation or alteration of AOSP's verifier.
        with contextlib.redirect_stderr(io.StringIO()):
            valid = avb.verify_vbmeta_signature(header, blob)
    except avb.AvbError as error:
        # OpenSSL can reject a corrupt signature by returning a nonzero status.
        # Missing executables and DER generation failures remain fatal errors.
        if not str(error).startswith('Error verifying data:'):
            raise
        valid = False
    result['embeddedKeySignatureVerified'] = bool(valid)
    result['status'] = ('embedded-key-signature-valid' if valid else
                        'signature-mismatch' if result['digestMatches'] else 'digest-mismatch')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--avbtool', required=True)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    with open(args.avbtool, 'rb') as source:
        tool = source.read(MAX_BLOB + 1)
    if hashlib.sha256(tool).hexdigest() != TOOL_SHA256:
        raise ValueError('Pinned AOSP avbtool source checksum differs')
    # Execute exactly the checked snapshot, without rereading it or using pyc.
    avb = types.ModuleType('pinned_aosp_avbtool')
    avb.__file__ = args.avbtool
    exec(compile(tool, args.avbtool, 'exec'), avb.__dict__)
    raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        raise ValueError('Oversized probe request')
    request = json.loads(raw)
    inputs = request['inputs']
    if not isinstance(inputs, list) or len(inputs) > 64:
        raise ValueError('Invalid probe batch')
    ids = []
    for item in inputs:
        if (not isinstance(item.get('id'), str) or not isinstance(item.get('blob'), str)
                or len(item['blob']) > 4 * ((MAX_BLOB + 2) // 3)
                or item['id'] in ids):
            raise ValueError('Invalid probe input')
        ids.append(item['id'])
    response = {'schema': 1, 'toolSha256': TOOL_SHA256,
                'results': [verify(avb, item) for item in inputs]}
    print(json.dumps(response, separators=(',', ':')))


if __name__ == '__main__':
    main()
