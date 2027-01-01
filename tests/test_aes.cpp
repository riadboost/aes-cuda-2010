// AESLite tests, using the official FIPS-197 vectors.
//   ./test_aes                      runs the tests
//   ./test_aes --encrypt <hex key>  encrypts stdin to stdout, block by block (ECB)
#include "../aeslite.h"
#include "../aes_core.h"

static int errors = 0;

struct ExpandedKey {
	unsigned char words[44][4];
	unsigned char *keys[44];

	ExpandedKey(AESLite &aes,const unsigned char *key){
		unsigned char keyCopy[16];
		memcpy(keyCopy,key,16);
		for(int i = 0;i<44;i++) keys[i] = words[i];
		aes.key_get(keyCopy,keys,4);
	}
};

static void hex(const char *text,unsigned char *bytes){
	for(int i = 0;i<16;i++){
		unsigned int v = 0;
		sscanf(text+2*i,"%2x",&v);
		bytes[i] = (unsigned char)v;
	}
}

static void check(const char *name,const unsigned char *actual,const unsigned char *expected,int n){
	bool ok = memcmp(actual,expected,n) == 0;
	printf("%s %s\n",ok ? "OK    " : "ERROR ",name);
	if (!ok) errors++;
}

static void testVector(const char *name,const char *hkey,const char *hplain,const char *hcipher){
	unsigned char key[16],plain[16],cipher[16],output[16],decrypted[16];
	char title[128];
	hex(hkey,key); hex(hplain,plain); hex(hcipher,cipher);

	AESLite aes;
	ExpandedKey c(aes,key);

	aes.Test_coding(plain,output,c.keys);
	snprintf(title,sizeof title,"%s: encryption",name);
	check(title,output,cipher,16);

	aes.Test_decoding(cipher,decrypted,c.keys);
	snprintf(title,sizeof title,"%s: decryption",name);
	check(title,decrypted,plain,16);
}

static int encrypt(const char *hkey){
	unsigned char key[16],block[16],output[16];
	if (strlen(hkey) != 32) { fprintf(stderr,"key: 32 hex characters\n"); return 2; }
	hex(hkey,key);
	AESLite aes;
	ExpandedKey c(aes,key);
	while(fread(block,1,16,stdin) == 16){
		aes.Test_coding(block,output,c.keys);
		fwrite(output,1,16,stdout);
	}
	return 0;
}

int main(int argc,char **argv){
	if (argc == 3 && strcmp(argv[1],"--encrypt") == 0) return encrypt(argv[2]);

	{	// FIPS-197 Appendix A.1: first computed word and last word of the expanded key
		unsigned char key[16];
		const unsigned char w4[4] = {0xa0,0xfa,0xfe,0x17}, w43[4] = {0xb6,0x63,0x0c,0xa6};
		hex("2b7e151628aed2a6abf7158809cf4f3c",key);
		AESLite aes;
		ExpandedKey c(aes,key);
		check("FIPS-197 A.1: key word 4",c.keys[4],w4,4);
		check("FIPS-197 A.1: key word 43",c.keys[43],w43,4);
	}

	testVector("FIPS-197 B","2b7e151628aed2a6abf7158809cf4f3c",
		"3243f6a8885a308d313198a2e0370734","3925841d02dc09fbdc118597196a0b32");
	testVector("FIPS-197 C.1","000102030405060708090a0b0c0d0e0f",
		"00112233445566778899aabbccddeeff","69c4e0d86a7b0430d8cdb78070b4c55a");

	{	// encrypt then decrypt various blocks (fixed seed)
		srand(2010);
		bool ok = true;
		AESLite aes;
		for(int n = 0;n<1000;n++){
			unsigned char key[16],plain[16],cipher[16],decrypted[16];
			for(int i = 0;i<16;i++){ key[i] = rand()&0xff; plain[i] = rand()&0xff; }
			ExpandedKey c(aes,key);
			aes.Test_coding(plain,cipher,c.keys);
			aes.Test_decoding(cipher,decrypted,c.keys);
			if (memcmp(plain,decrypted,16) != 0) ok = false;
		}
		printf("%s encrypt then decrypt on 1000 blocks\n",ok ? "OK    " : "ERROR ");
		if (!ok) errors++;
	}

	{	// aes_core.h, the CUDA kernel computation, must give the same result as AESLite
		srand(197);
		bool ok = true;
		AESLite aes;
		for(int n = 0;n<1000;n++){
			unsigned char key[16],plain[16],expected[16],output[16];
			for(int i = 0;i<16;i++){ key[i] = rand()&0xff; plain[i] = rand()&0xff; }
			ExpandedKey c(aes,key);
			aes.Test_coding(plain,expected,c.keys);
			aes_encrypt_block(plain,output,&c.words[0][0],aes.Sbox_get());
			if (memcmp(output,expected,16) != 0) ok = false;
		}
		printf("%s CUDA kernel computation (on CPU) = AESLite on 1000 blocks\n",ok ? "OK    " : "ERROR ");
		if (!ok) errors++;
	}

	printf("%d error(s)\n",errors);
	return errors ? 1 : 0;
}
