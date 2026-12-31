/*
	AES-128 encryption on the GPU.

	In 2010, 16 threads were meant to share the 16 bytes of one AES block. Here each thread
	encrypts a full block: blocks are independent, so no synchronization is needed.
*/
#include <cuda_runtime.h>
#include "aeslite.h"
#include "aes_core.h"
#include "aeslite_cuda.h"

#define THREADS_PER_BLOCK 256

/********************************************************
 *	Kernel Coding
 *  @param inbyte     : the data to encrypt
 *  @param outbyte    : the encrypted data
 *  @param roundKeys  : the expanded key (176 bytes)
 *  @param Sbox       : the substitution table
 *  @param blockCount : the number of 16-byte AES blocks
 *********************************************************/
__global__ void
k_Coding(const unsigned char *inbyte,unsigned char *outbyte,const unsigned char *roundKeys,const unsigned char *Sbox,int blockCount){
	long long block = (long long)blockIdx.x * blockDim.x + threadIdx.x;

	if (block < blockCount)
		aes_encrypt_block(inbyte + 16*block,outbyte + 16*block,roundKeys,Sbox);
}

static bool
cuda_ok(cudaError_t error,const char *step){
	if (error == cudaSuccess) return true;
	fprintf(stderr,"CUDA, %s : %s\n",step,cudaGetErrorString(error));
	return false;
}

int // 0 Ok , -1 error
AESLite_cuda_Coding(const unsigned char *inbyte,unsigned char *outbyte,int blockCount,const unsigned char *key){
	if (blockCount < 0) return -1;
	if (blockCount == 0) return 0;

	// the key is expanded only once, on the CPU
	AESLite aes;
	unsigned char keyCopy[16],expanded[AES_EXPANDED_KEY_SIZE];
	unsigned char *words[AES_EXPANDED_KEY_SIZE/4];
	memcpy(keyCopy,key,16);
	for(int i = 0;i<AES_EXPANDED_KEY_SIZE/4;i++) words[i] = expanded + 4*i;
	aes.key_get(keyCopy,words,4);

	size_t size = (size_t)blockCount * 16;
	int gridSize = (int)(((long long)blockCount + THREADS_PER_BLOCK - 1) / THREADS_PER_BLOCK);
	unsigned char *d_in = NULL,*d_out = NULL,*d_keys = NULL,*d_sbox = NULL;

	bool ok = cuda_ok(cudaMalloc(&d_in,size),"input allocation")
		&& cuda_ok(cudaMalloc(&d_out,size),"output allocation")
		&& cuda_ok(cudaMalloc(&d_keys,AES_EXPANDED_KEY_SIZE),"key allocation")
		&& cuda_ok(cudaMalloc(&d_sbox,256),"Sbox allocation")
		&& cuda_ok(cudaMemcpy(d_in,inbyte,size,cudaMemcpyHostToDevice),"input copy")
		&& cuda_ok(cudaMemcpy(d_keys,expanded,AES_EXPANDED_KEY_SIZE,cudaMemcpyHostToDevice),"key copy")
		&& cuda_ok(cudaMemcpy(d_sbox,aes.Sbox_get(),256,cudaMemcpyHostToDevice),"Sbox copy");

	if (ok){
		k_Coding<<<gridSize,THREADS_PER_BLOCK>>>(d_in,d_out,d_keys,d_sbox,blockCount);
		ok = cuda_ok(cudaGetLastError(),"kernel launch")
			&& cuda_ok(cudaMemcpy(outbyte,d_out,size,cudaMemcpyDeviceToHost),"output copy");
	}

	// cudaFree(NULL) does nothing
	cudaFree(d_in);
	cudaFree(d_out);
	cudaFree(d_keys);
	cudaFree(d_sbox);

	return ok ? 0 : -1;
}
