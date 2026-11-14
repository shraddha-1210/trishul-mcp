"""Layer 2b package. Importing it prepares the OpenMP runtime before torch or faiss load.

On Windows, faiss-cpu ships libomp140 and PyTorch ships libiomp5md. When both initialise in
one process the second aborts it with "OMP: Error #15", in either import order. The vendor
workaround is KMP_DUPLICATE_LIB_OK=TRUE, which Intel documents as unsupported. It is set here
on Windows only, and only if the caller has not set it. FAISS is also pinned to one OpenMP
thread (see search.py), so the two runtimes never run parallel regions concurrently inside
FAISS. tests/test_layer.py checks HNSW results against exact numpy search under this
setting. Linux (the Docker images) links a single runtime and is not affected.
"""
import os
import sys

if sys.platform == "win32":
    os.environ.setdefault("KMP_DUPLICATE_LIB_OK", "TRUE")

import torch  # noqa: E402,F401  (load before faiss so import order is the same everywhere)
