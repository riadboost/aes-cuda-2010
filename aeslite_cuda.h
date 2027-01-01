#ifndef AESLITE_CUDA_H
#define AESLITE_CUDA_H

// Encrypts blockCount blocks of 16 bytes on the GPU (AES-128, ECB mode).
// Returns 0 on success, -1 on error (the CUDA message is written to stderr).
int AESLite_cuda_Coding(const unsigned char *inbyte,unsigned char *outbyte,int blockCount,const unsigned char *key);

#endif
