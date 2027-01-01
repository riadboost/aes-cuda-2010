#include <stdio.h>
#include <stdlib.h>
#include <string.h>

class AESLite
{
	public :
		AESLite();
		~AESLite();

		int Coding(char* filein,char* fileout,unsigned char*key);
		int Decoding(char* filein, char *fileout,unsigned char*key);

		int Test_coding(unsigned char * inbyte , unsigned char * outbyte , unsigned char **key);
		int Test_decoding(unsigned char * inbyte , unsigned char * outbyte , unsigned char **key);

		void key_get(unsigned char *key,unsigned char ** cle,int Nk);

		int SboxTest(unsigned char *inbyte,unsigned char *key);

		const unsigned char *Sbox_get() const { return Sbox; } // used by the CUDA version
		
	
	private :

		int ps_Coding(unsigned char *inbyte, unsigned char *outbyte,unsigned char **cle);
		int ps_Decoding(unsigned char *inbyte, unsigned char *outbyte,unsigned char **cle);
		

		void init();

		void AddRoundKeys(unsigned char *inbyte,unsigned char **cle); // adds a round key to the current block (encryption and decryption). Expanded AES-128 keys are 11 x 128 bits.

		void LoadBlock(unsigned char *stat,unsigned char *inbyte); // copies a block into the state, column by column (FIPS-197 3.4).
		void StoreBlock(unsigned char *outbyte,unsigned char *stat); // the reverse: copies the state into a block.

		void MixColumns(unsigned char *inbyte); // mixes the 4 bytes of each column (encryption).

		void RotWord(unsigned char *inbyte); // used by the key expansion: rotates a 4-byte word.

		void ShiftRows(unsigned char *inbyte); // rotates the last three rows of the block (encryption).

		void SubBytes(unsigned char *inbyte); // replaces each byte of the block using the S-box (encryption).
		void SubWord(unsigned char *inbyte); // used by the key expansion: applies the S-box to the 4 bytes of a word.

		void Xorword(unsigned char *inbyte,unsigned char* Rco);

		void InvMixColumns(unsigned char *inbyte);
		void InvShiftRows(unsigned char *inbyte);
		void InvSubBytes(unsigned char *inbyte);

		void printBytes(unsigned char *inbyte);

		unsigned char deger2(int x);
		unsigned char multiplication(unsigned char x,unsigned char y);

		char* K; // the encryption key.
		int Nb; // number of columns (32-bit words) in the block. Nb = 4 for AESLite.
		int Nk; // number of 32-bit words in the key. AES allows Nk = 4, 6 or 8, AESLite only uses Nk = 4.
		int Nr; // number of rounds, depends on Nb and Nk. AES uses Nr = 10, 12 or 14, here Nr = 10.
		unsigned char Rcon[256]; // round constants.
		unsigned char Sbox[256]; // S-box table
		unsigned char Sboxi[256]; // inverse S-box table
		int degerpoly[18];
		int *mul2;
};
