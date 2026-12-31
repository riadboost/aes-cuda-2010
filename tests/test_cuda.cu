// CUDA kernel test. Needs an NVIDIA GPU to run.
#include "../aeslite.h"
#include "../aeslite_cuda.h"

int main(){
	// FIPS-197 Appendix C.1
	unsigned char key[16],plain[16],output[16];
	const unsigned char expected[16] = {	0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
						0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};
	for(int i = 0;i<16;i++){ key[i] = i; plain[i] = 0x11*i; }

	if (AESLite_cuda_Coding(plain,output,1,key) != 0) return 2;
	bool vectorOk = memcmp(output,expected,16) == 0;
	printf("%s FIPS-197 C.1 on GPU\n",vectorOk ? "OK    " : "ERROR ");

	// 100003 blocks: not a multiple of the CUDA thread block size
	const int n = 100003;
	unsigned char *in = (unsigned char*)malloc(16*n);
	unsigned char *gpu = (unsigned char*)malloc(16*n);
	srand(2010);
	for(int i = 0;i<16*n;i++) in[i] = rand()&0xff;

	if (AESLite_cuda_Coding(in,gpu,n,key) != 0) return 2;

	AESLite aes;
	unsigned char words[44][4],*keys[44],cpu[16];
	for(int i = 0;i<44;i++) keys[i] = words[i];
	aes.key_get(key,keys,4);

	int different = 0;
	for(int b = 0;b<n;b++){
		aes.Test_coding(in+16*b,cpu,keys);
		if (memcmp(cpu,gpu+16*b,16) != 0) different++;
	}
	printf("%s GPU = CPU on %d blocks (%d different)\n",different ? "ERROR " : "OK    ",n,different);

	free(in);
	free(gpu);
	return (vectorOk && different == 0) ? 0 : 1;
}
