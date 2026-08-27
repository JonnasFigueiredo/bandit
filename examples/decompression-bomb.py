import bz2
import gzip
import lzma
import zlib

# Vulnerable: one-shot decompression of untrusted data with no size limit
gzip.decompress(payload)
zlib.decompress(payload)
bz2.decompress(payload)
lzma.decompress(payload)

# Vulnerable: reading a compressed file without a size limit
gzip.open(path).read()
bz2.open(path).read()
lzma.open(path).read()

# Okay: compression is not affected
gzip.compress(data)
zlib.compress(data)

# Okay: a size limit is passed to read()
gzip.open(path).read(1024)
lzma.open(path).read(size=1024)

# Okay: opening without reading the whole stream at once
handle = gzip.open(path)
