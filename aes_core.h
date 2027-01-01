#ifndef AES_CORE_H
#define AES_CORE_H

/*
	Encrypts a single AES-128 block (FIPS-197).
	This code is built for the GPU (kernel in aeslite.cu) and for the CPU (tests/test_aes.cpp),
	so the CPU tests check the same computation as the kernel.
*/

#ifdef __CUDACC__
#define AES_HD __host__ __device__
#else
#define AES_HD
#endif

#define AES_NB 4   // number of columns in a block
#define AES_NR 10  // number of rounds for a 128-bit key
#define AES_EXPANDED_KEY_SIZE (4*AES_NB*(AES_NR+1)) // expanded key: 176 bytes

// multiplication by 2 in GF(2^8), modulo X8 + X4 + X3 + X + 1 (283)
AES_HD inline unsigned char
aes_mul2(unsigned char x){
	return (unsigned char)((x<<1) ^ ((x & 0x80) ? 0x1b : 0));
}

AES_HD inline void
aes_AddRoundKeys(unsigned char *stat,const unsigned char *roundKeys){
	for(int row = 0;row<4;row++)
		for(int col = 0;col<AES_NB;col++) stat[row*4+col] ^= roundKeys[4*col+row];
}

AES_HD inline void
aes_SubBytes(unsigned char *stat,const unsigned char *Sbox){
	for(int i = 0;i<16;i++) stat[i] = Sbox[stat[i]];
}

AES_HD inline void
aes_ShiftRows(unsigned char *stat){
	for(int row = 1;row<4;row++){
		unsigned char work[4];
		for(int col = 0;col<AES_NB;col++) work[col] = stat[row*4 + (col+row)%AES_NB];
		for(int col = 0;col<AES_NB;col++) stat[row*4+col] = work[col];
	}
}

AES_HD inline void
aes_MixColumns(unsigned char *stat){
	for(int col = 0;col<AES_NB;col++){
		unsigned char a = stat[col], b = stat[4+col], c = stat[8+col], d = stat[12+col];
		// 3*x = 2*x ^ x
		stat[col]    = (unsigned char)(aes_mul2(a) ^ aes_mul2(b) ^ b ^ c ^ d);
		stat[4+col]  = (unsigned char)(a ^ aes_mul2(b) ^ aes_mul2(c) ^ c ^ d);
		stat[8+col]  = (unsigned char)(a ^ b ^ aes_mul2(c) ^ aes_mul2(d) ^ d);
		stat[12+col] = (unsigned char)(aes_mul2(a) ^ a ^ b ^ c ^ aes_mul2(d));
	}
}

/*
 *	@param inbyte    : the 16 bytes to encrypt
 *	@param outbyte   : the 16 encrypted bytes
 *	@param roundKeys : the expanded key, AES_EXPANDED_KEY_SIZE bytes
 *	@param Sbox      : the substitution table, 256 bytes
 */
AES_HD inline void
aes_encrypt_block(const unsigned char *inbyte,unsigned char *outbyte,const unsigned char *roundKeys,const unsigned char *Sbox){
	unsigned char stat[16];

	for(int row = 0;row<4;row++)
		for(int col = 0;col<AES_NB;col++) stat[row*4+col] = inbyte[row+4*col];

	aes_AddRoundKeys(stat,roundKeys);

	for(int round = 1;round<AES_NR;round++){
		aes_SubBytes(stat,Sbox);
		aes_ShiftRows(stat);
		aes_MixColumns(stat);
		aes_AddRoundKeys(stat,roundKeys + 16*round);
	}

	aes_SubBytes(stat,Sbox);
	aes_ShiftRows(stat);
	aes_AddRoundKeys(stat,roundKeys + 16*AES_NR);

	for(int row = 0;row<4;row++)
		for(int col = 0;col<AES_NB;col++) outbyte[row+4*col] = stat[row*4+col];
}

#endif
