# AES Lite: C++ and CUDA (2010)

AES-128 written from scratch in C++, then ported to CUDA. I wrote it between November 2009 and January 2010 to learn cryptography and GPU programming, and put it online in 2026.

## Did it work in 2010?

**Yes, the C++ version worked!** My test log from 28 November 2009 shows a block being encrypted, then decrypted back to the original.

There was just one small detail: it was not quite AES. The code understood itself perfectly, but no other AES program could have read its output. I found out 16 years later, when it was finally compared with the official test vectors.

| | 2010 | 2026 |
|---|---|---|
| C++: encrypt, then decrypt | works | works |
| C++: same result as standard AES (FIPS-197) | no | yes |
| CUDA | draft, did not compile | compiles, not run on a GPU yet |

The first two commits contain the 2010 code, dated from the file timestamps.

## Build and test

```sh
make             # demo program: ./AESLite
make test        # official vectors and comparison with OpenSSL
make sanitize    # same vectors, with memory checks
make check-cuda  # needs the CUDA Toolkit and an NVIDIA GPU
```

## Limits

This is a learning project: AES-128 in ECB mode only, and no decryption on the GPU. Do not use it to protect real data.

## License

[MIT](LICENSE)
