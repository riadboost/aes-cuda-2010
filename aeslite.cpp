#include "aeslite.h"
/**
 *
 */
AESLite::AESLite(){
	// AESLite parameters
	Nb = 4;
	Nk = 4;
	Nr = 10;

	init();
}

/**
 * 
 */
AESLite::~AESLite(){
}

/**
 *
 */
int // 0 Ok , x error
AESLite::Coding(char* filein,char* fileout,unsigned char*key){
	
	return 0;
}

/**
 *
 */
int // 0 Ok , x error
AESLite::Decoding(char* filein, char *fileout,unsigned char*key){
	return 0;
}

/**
 * Encryption test on one block, with one key 
 */
int 
AESLite::Test_coding(unsigned char * inbyte , unsigned char * outbyte , unsigned char **key){

	

	ps_Coding(inbyte,outbyte,key);

	return 0;
}

/**
 *
 */
int 
AESLite::Test_decoding(unsigned char * inbyte , unsigned char * outbyte , unsigned char **key){

	ps_Decoding(inbyte,outbyte,key);

	return 0;
}
//----------------------------------------------------------------------//
// private //

/**
 *
 */
int // 0 Ok , x error
AESLite::ps_Coding(unsigned char *inbyte, unsigned char *outbyte,unsigned char**cle){


	unsigned char *stat;

	stat = (unsigned char *)malloc(16);

	LoadBlock(stat,inbyte);

	
	AddRoundKeys(stat,&cle[0]); //0
	
	for(int tour = 1;tour <Nr;tour++){	// AESLite round
		SubBytes(stat); // 1
		ShiftRows(stat); // 2
		MixColumns(stat); // 3				
		AddRoundKeys(stat,&cle[tour*Nb]); // 0
	}	
	SubBytes(stat); // 1	
	ShiftRows(stat); // 2	
	AddRoundKeys(stat,&cle[Nr*Nb]); //0
	StoreBlock(outbyte,stat);

	return 0;
}

/**
 *
 */
int 
AESLite::ps_Decoding(unsigned char *inbyte, unsigned char *outbyte,unsigned char **cle){
	
	unsigned char * stat = (unsigned char *)malloc(16);

	LoadBlock(stat,inbyte);
	
	AddRoundKeys(stat,&cle[Nr*Nb]); //0
	
	for(int tour = Nr-1;tour > 0 ; tour--){
				
		InvShiftRows(stat); // 2
		InvSubBytes(stat); // 1				
		AddRoundKeys(stat,&cle[tour*Nb]); // 0
		InvMixColumns(stat); // 3
	}

	InvShiftRows(stat); //2
	InvSubBytes(stat); // 1
	AddRoundKeys(stat,&cle[0]); //0
	
	StoreBlock(outbyte,stat);

	return 0;
}
/**
 * 
 */
void 
AESLite::key_get(unsigned char *key,unsigned char ** cle,int Nk){

	
	unsigned char* temp = (unsigned char*)malloc(4);
	unsigned char* temp2 = (unsigned char*)malloc(4);
	unsigned char* temp3 = (unsigned char*)malloc(4);

	int i , r ;
	for(i = 0 ; i < Nk; i++)
		for(r = 0;r<4;r++)
			cle[i][r] = key[4*i+r];

	i = Nk;

	while(i<(Nb * (Nr + 1))){
		memcpy(temp,cle[i-1],4);
		if ((i % Nk) == 0) {
			RotWord(temp);
			SubWord(temp);
			temp3[0] = Rcon[i/Nk];
			temp3[1] = temp3[2] = temp3[3] = 0;			
			Xorword(temp,temp3);
		}else 
			if ((Nk > 6 )and((i % Nk) == 4)){
				SubWord(temp);
			}
		memcpy(temp2,cle[i-Nk],4);
		Xorword(temp2,temp);
		memcpy(cle[i],temp2,4);
		i++;
	}
	
}

/**
 * copies a block into the state: byte i goes to row i%4, column i/4 (FIPS-197 3.4)
 */
void 
AESLite::LoadBlock(unsigned char *stat,unsigned char *inbyte){
	for(int row = 0;row<4;row++)
		for(int col = 0;col<Nb;col++) stat[row*4+col] = inbyte[row+4*col];
}

/**
 * copies the state into a block
 */
void 
AESLite::StoreBlock(unsigned char *outbyte,unsigned char *stat){
	for(int row = 0;row<4;row++)
		for(int col = 0;col<Nb;col++) outbyte[row+4*col] = stat[row*4+col];
}

/**
 * adds a round key to the current block (encryption and decryption).
 */
void 
AESLite::AddRoundKeys(unsigned char *inbyte,unsigned char **cle){
	// wbyte : work byte
	unsigned char *wbyte = (unsigned char *)malloc(16);

	for(int col = 0;col<Nb;col++)
		for(int row = 0;row<4;row++) // each column uses its own key word
			wbyte[row*4+col] = (unsigned char)(inbyte[row*4+col]^cle[col][row]);
	
	memcpy(inbyte,wbyte,16);
	/*
		CUDA part

		create the shared work space of the block: workshared 
		call this kernel function with one block and a 4x4 grid of threads 

__device__ void
addRoundKeys(unsigned char *inbyte,unsigned char *cle,unsigned int *output){
		
	__shared__ unsigned char workshared[16];

	int row = threadIdx.y, col = threadIdx.x;
	wordshared[row+col] = (unsigned char)(inbyte[row+col]^cle[col]);

	// write directly to memory, in a block of 4 int 		
	output[row+col] = wordshared[row+col];

}
		
	*/

}

/**
 * mixes the 4 bytes of each column (encryption).
 */
void 
AESLite::MixColumns(unsigned char *inbyte){
	// wbyte : work byte
	unsigned char *wbyte = (unsigned char *)malloc(16);

	for(int col = 0;col <Nb;col++){
		wbyte[col] = (unsigned char)( multiplication(2,inbyte[col]) ^ multiplication(3,inbyte[col+4]) ^ 
						inbyte[col+8] ^ inbyte[col+12]);
		wbyte[4+col] = (unsigned char)( inbyte[col] ^ multiplication(2,inbyte[col+4]) ^ 
						multiplication(3,inbyte[col+8])^inbyte[col+12]);
		wbyte[8+col] = (unsigned char)( inbyte[col] ^ inbyte[col+4] ^ 
						multiplication(2,inbyte[col+8]) ^ multiplication(3,inbyte[col+12]));
		wbyte[12+col] = (unsigned char)( multiplication(3,inbyte[col]) ^ inbyte[col+4] ^ 
						inbyte[col+8] ^ multiplication(2,inbyte[col+12]));
	}
	
	memcpy(inbyte,wbyte,16);
	/*

__device__ void
MixColumns(unsigned char * inbyte , unsigned char * output){
	__shared__ wordshared[16];
	
	int col = threadIdx.x,row = threadIdx.y;
	workshared[row*4] = (unsigned char)();
		
}
	*/

}

/**
 * used by the key expansion: rotates a 4-byte word.
 */
void 
AESLite::RotWord(unsigned char *inbyte){
	unsigned char tmp = inbyte[0];
	for(int i = 0;i<4;i++) inbyte[i] = inbyte[i+1];
	inbyte[3] = tmp;
	/*
__device__ void
RotWord(unsigned char * inbyte , unsigned char * output){
	int row = threadIdx.x;	
	output[row] = inbyte[(row+1)%4];
}
	*/
// 
}

/**
 * rotates the last three rows of the block (encryption).
 */
void 
AESLite::ShiftRows(unsigned char *inbyte){
	// wbyte : work byte
	unsigned char *wbyte = (unsigned char *)malloc(16);

	for(int row = 0;row<4;row++) // rows
		for(int col = 0;col<Nb;col++)
			wbyte[row*4+col] = inbyte[row*4 + ((col + row)%Nb)];
	
	memcpy(inbyte,wbyte,16);
	/*
__device__ void
ShiftRows(unsigned char* inbyte , unsigned char * outbyte){
	__shared__ unsigned char work[16];
	int row = threadIdx.x , col = threadIdx.y;
	outbyte[row*4+col] = inbyte[row*4 + ((col+row))%Nb)];
}
	*/

}

/**
 * replaces each byte of the block using the S-box (encryption).
 */
void 
AESLite::SubBytes(unsigned char *inbyte){		
	for(int i = 0;i<16;i++)
		inbyte[i] = Sbox[inbyte[i]];
	/*
__device__ void
SubBytes(unsigned char * inbyte,unsigned char * outbyte){
	outbyte[threadIdx.x] = Sbox[inbyte[threadIdx.x]];
}
	*/
}

/**
 * used by the key expansion: applies the S-box to the 4 bytes of a word.
 */
void 
AESLite::SubWord(unsigned char *inbyte){
	for(int i = 0;i<4;i++)
		inbyte[i] = Sbox[inbyte[i]];

}
/**
 *
 */
void 
AESLite::Xorword(unsigned char *inbyte,unsigned char* Rco){
	for(int i = 0;i<4;i++) inbyte[i] = (unsigned char)(inbyte[i]^Rco[i]);
	/*
__device__ void
Xorword(unsigned char * inbyte , unsigned char * outbyte){
	outbyte[threadIdx.x] = 
}
	*/
}

/**
 * inverse of MixColumns (decryption). 
 */ 
void 
AESLite::InvMixColumns(unsigned char *inbyte){
	unsigned char * temps = (unsigned char*)malloc(16);

	for(int col= 0;col<Nb;col++){
		temps[col] = (unsigned char)( 	multiplication(0x0e,inbyte[col]) ^ multiplication(0x0b,inbyte[col+4]) ^ 
						multiplication(0x0d,inbyte[col+8]) ^ multiplication(0x09,inbyte[col+12]));

		temps[4+col] = (unsigned char)( multiplication(0x09,inbyte[col]) ^ multiplication(0x0e,inbyte[col+4]) ^ 
						multiplication(0x0b,inbyte[col+8])^multiplication(0x0d,inbyte[col+12]));

		temps[8+col] = (unsigned char)( multiplication(0x0d,inbyte[col]) ^ multiplication(0x09,inbyte[col+4]) ^ 
						multiplication(0x0e,inbyte[col+8]) ^ multiplication(0x0b,inbyte[col+12]));

		temps[12+col] = (unsigned char)( multiplication(0x0b,inbyte[col]) ^ multiplication(0x0d,inbyte[col+4]) ^ 
						multiplication(0x09,inbyte[col+8]) ^ multiplication(0x0e,inbyte[col+12]));

	}

	memcpy(inbyte,temps,16);
}

/**
 *
 */
void 
AESLite::InvShiftRows(unsigned char *inbyte){
	unsigned char * temps = (unsigned char *)malloc(16);
	for(int r = 0;r<4;r++)
		for(int c = 0;c<Nb;c++) temps[r*4+((c+r)%Nb)] = inbyte[r*4+c];

	memcpy(inbyte,temps,16);
}
/**
 *
 */
void 
AESLite::InvSubBytes(unsigned char *inbyte){
	for(int i=0;i<16;i++) inbyte[i] = Sboxi[inbyte[i]];
}

/**
 *
 */
void 
AESLite::printBytes(unsigned char *inbyte){
	printf("\n{\n");
	for(int i = 0;i <4;i++) { for(int r = 0 ; r < 4 ; r++ ) printf("%d ,",inbyte[i*4+r]); printf("\n");}
	printf("}\n");
}

/**
 * Initialization
 */
void 
AESLite::init(){
	// S-box initialization
	//printf("AESLite --> Begin Init \n");
	Rcon = (unsigned char *)malloc(256);
	Sbox = (unsigned char *)malloc(256);
	Sboxi= (unsigned char *)malloc(256);
	
	degerpoly = (int *)malloc(18*sizeof(int));
	//mul2 = (int *)malloc(9*sizeof(int));
	

	
	unsigned char * tRcon = Rcon;

	degerpoly[0] = 256;
	degerpoly[9] = 1;

	for(int i = 1 ; i< 9; i++){
		degerpoly[i] = degerpoly[i-1]*2;
		degerpoly[i+9] = degerpoly[i+8]*2;
		//printf("we are here degerpoly[9] = %d \n",degerpoly[9]);
	}

	tRcon[0] = 0; // not used
	tRcon[1] = 1; // FIPS-197 5.2 : Rcon[1] = 1, then x2 each time

	//printf("Rcon[0] =  %d\n",tRcon[0]);

	for(int i = 2 ;i <256;i++){
		//printf("Rcon[%d] x 2 = %d\n",i-1,tRcon[i-1]*2); 	
		tRcon[i] = multiplication(tRcon[i-1],2);
		//printf("Rcon[%d] = %d\n",i,tRcon[i]);
	}

	Sbox[0] = 0x63;Sbox[1] = 0x7c;Sbox[2] = 0x77;Sbox[3] = 0x7b;Sbox[4] = 0xf2;Sbox[5] = 0x6b;Sbox[6] = 0x6f;Sbox[7] = 0xc5;
	Sbox[8] = 0x30;Sbox[9] = 0x01;Sbox[10] = 0x67;Sbox[11] = 0x2b;Sbox[12] = 0xfe;Sbox[13] = 0xd7;Sbox[14] = 0xab;Sbox[15] = 0x76;
	Sbox[16] = 0xca;Sbox[17] = 0x82;Sbox[18] = 0xc9;Sbox[19] = 0x7d;Sbox[20] = 0xfa;Sbox[21] = 0x59;Sbox[22] = 0x47;Sbox[23] = 0xf0;
	Sbox[24] = 0xad;Sbox[25] = 0xd4;Sbox[26] = 0xa2;Sbox[27] = 0xaf;Sbox[28] = 0x9c;Sbox[29] = 0xa4;Sbox[30] = 0x72;Sbox[31] = 0xc0;
	Sbox[32] = 0xb7;Sbox[33] = 0xfd;Sbox[34] = 0x93;Sbox[35] = 0x26;Sbox[36] = 0x36;Sbox[37] = 0x3f;Sbox[38] = 0xf7;Sbox[39] = 0xcc;
	Sbox[40] = 0x34;Sbox[41] = 0xa5;Sbox[42] = 0xe5;Sbox[43] = 0xf1;Sbox[44] = 0x71;Sbox[45] = 0xd8;Sbox[46] = 0x31;Sbox[47] = 0x15;
	Sbox[48] = 0x04;Sbox[49] = 0xc7;Sbox[50] = 0x23;Sbox[51] = 0xc3;Sbox[52] = 0x18;Sbox[53] = 0x96;Sbox[54] = 0x05;Sbox[55] = 0x9a;
	Sbox[56] = 0x07;Sbox[57] = 0x12;Sbox[58] = 0x80;Sbox[59] = 0xe2;Sbox[60] = 0xeb;Sbox[61] = 0x27;Sbox[62] = 0xb2;Sbox[63] = 0x75;
	Sbox[64] = 0x09;Sbox[65] = 0x83;Sbox[66] = 0x2c;Sbox[67] = 0x1a;Sbox[68] = 0x1b;Sbox[69] = 0x6e;Sbox[70] = 0x5a;Sbox[71] = 0xa0;
	Sbox[72] = 0x52;Sbox[73] = 0x3b;Sbox[74] = 0xd6;Sbox[75] = 0xb3;Sbox[76] = 0x29;Sbox[77] = 0xe3;Sbox[78] = 0x2f;Sbox[79] = 0x84;
	Sbox[80] = 0x53;Sbox[81] = 0xd1;Sbox[82] = 0x00;Sbox[83] = 0xed;Sbox[84] = 0x20;Sbox[85] = 0xfc;Sbox[86] = 0xb1;Sbox[87] = 0x5b;
	Sbox[88] = 0x6a;Sbox[89] = 0xcb;Sbox[90] = 0xbe;Sbox[91] = 0x39;Sbox[92] = 0x4a;Sbox[93] = 0x4c;Sbox[94] = 0x58;Sbox[95] = 0xcf;
	Sbox[96] = 0xd0;Sbox[97] = 0xef;Sbox[98] = 0xaa;Sbox[99] = 0xfb;Sbox[100] = 0x43;Sbox[101] = 0x4d;Sbox[102] = 0x33;Sbox[103] = 0x85;
	Sbox[104] = 0x45;Sbox[105] = 0xf9;Sbox[106] = 0x02;Sbox[107] = 0x7f;Sbox[108] = 0x50;Sbox[109] = 0x3c;Sbox[110] = 0x9f;Sbox[111] = 0xa8;
	Sbox[112] = 0x51;Sbox[113] = 0xa3;Sbox[114] = 0x40;Sbox[115] = 0x8f;Sbox[116] = 0x92;Sbox[117] = 0x9d;Sbox[118] = 0x38;Sbox[119] = 0xf5;
	Sbox[120] = 0xbc;Sbox[121] = 0xb6;Sbox[122] = 0xda;Sbox[123] = 0x21;Sbox[124] = 0x10;Sbox[125] = 0xff;Sbox[126] = 0xf3;Sbox[127] = 0xd2;
	Sbox[128] = 0xcd;Sbox[129] = 0x0c;Sbox[130] = 0x13;Sbox[131] = 0xec;Sbox[132] = 0x5f;Sbox[133] = 0x97;Sbox[134] = 0x44;Sbox[135] = 0x17;
	Sbox[136] = 0xc4;Sbox[137] = 0xa7;Sbox[138] = 0x7e;Sbox[139] = 0x3d;Sbox[140] = 0x64;Sbox[141] = 0x5d;Sbox[142] = 0x19;Sbox[143] = 0x73;
	Sbox[144] = 0x60;Sbox[145] = 0x81;Sbox[146] = 0x4f;Sbox[147] = 0xdc;Sbox[148] = 0x22;Sbox[149] = 0x2a;Sbox[150] = 0x90;Sbox[151] = 0x88;
	Sbox[152] = 0x46;Sbox[153] = 0xee;Sbox[154] = 0xb8;Sbox[155] = 0x14;Sbox[156] = 0xde;Sbox[157] = 0x5e;Sbox[158] = 0x0b;Sbox[159] = 0xdb;
	Sbox[160] = 0xe0;Sbox[161] = 0x32;Sbox[162] = 0x3a;Sbox[163] = 0x0a;Sbox[164] = 0x49;Sbox[165] = 0x06;Sbox[166] = 0x24;Sbox[167] = 0x5c;
	Sbox[168] = 0xc2;Sbox[169] = 0xd3;Sbox[170] = 0xac;Sbox[171] = 0x62;Sbox[172] = 0x91;Sbox[173] = 0x95;Sbox[174] = 0xe4;Sbox[175] = 0x79;
	Sbox[176] = 0xe7;Sbox[177] = 0xc8;Sbox[178] = 0x37;Sbox[179] = 0x6d;Sbox[180] = 0x8d;Sbox[181] = 0xd5;Sbox[182] = 0x4e;Sbox[183] = 0xa9;
	Sbox[184] = 0x6c;Sbox[185] = 0x56;Sbox[186] = 0xf4;Sbox[187] = 0xea;Sbox[188] = 0x65;Sbox[189] = 0x7a;Sbox[190] = 0xae;Sbox[191] = 0x08;
	Sbox[192] = 0xba;Sbox[193] = 0x78;Sbox[194] = 0x25;Sbox[195] = 0x2e;Sbox[196] = 0x1c;Sbox[197] = 0xa6;Sbox[198] = 0xb4;Sbox[199] = 0xc6;
	Sbox[200] = 0xe8;Sbox[201] = 0xdd;Sbox[202] = 0x74;Sbox[203] = 0x1f;Sbox[204] = 0x4b;Sbox[205] = 0xbd;Sbox[206] = 0x8b;Sbox[207] = 0x8a;
	Sbox[208] = 0x70;Sbox[209] = 0x3e;Sbox[210] = 0xb5;Sbox[211] = 0x66;Sbox[212] = 0x48;Sbox[213] = 0x03;Sbox[214] = 0xf6;Sbox[215] = 0x0e;
	Sbox[216] = 0x61;Sbox[217] = 0x35;Sbox[218] = 0x57;Sbox[219] = 0xb9;Sbox[220] = 0x86;Sbox[221] = 0xc1;Sbox[222] = 0x1d;Sbox[223] = 0x9e;
	Sbox[224] = 0xe1;Sbox[225] = 0xf8;Sbox[226] = 0x98;Sbox[227] = 0x11;Sbox[228] = 0x69;Sbox[229] = 0xd9;Sbox[230] = 0x8e;Sbox[231] = 0x94;
	Sbox[232] = 0x9b;Sbox[233] = 0x1e;Sbox[234] = 0x87;Sbox[235] = 0xe9;Sbox[236] = 0xce;Sbox[237] = 0x55;Sbox[238] = 0x28;Sbox[239] = 0xdf;
	Sbox[240] = 0x8c;Sbox[241] = 0xa1;Sbox[242] = 0x89;Sbox[243] = 0x0d;Sbox[244] = 0xbf;Sbox[245] = 0xe6;Sbox[246] = 0x42;Sbox[247] = 0x68;
	Sbox[248] = 0x41;Sbox[249] = 0x99;Sbox[250] = 0x2d;Sbox[251] = 0x0f;Sbox[252] = 0xb0;Sbox[253] = 0x54;Sbox[254] = 0xbb;Sbox[255] = 0x16;	
	
	//printf("AESLite --> End Init \n");
	Sboxi[0] = 0x52;Sboxi[1] = 0x09;Sboxi[2] = 0x6a;Sboxi[3] = 0xd5;Sboxi[4] = 0x30;Sboxi[5] = 0x36;Sboxi[6] = 0xa5;Sboxi[7] = 0x38;
	Sboxi[8] = 0xbf;Sboxi[9] = 0x40;Sboxi[10] = 0xa3;Sboxi[11] = 0x9e;Sboxi[12] = 0x81;Sboxi[13] = 0xf3;Sboxi[14] = 0xd7;Sboxi[15] = 0xfb;
	Sboxi[16] = 0x7c;Sboxi[17] = 0xe3;Sboxi[18] = 0x39;Sboxi[19] = 0x82;Sboxi[20] = 0x9b;Sboxi[21] = 0x2f;Sboxi[22] = 0xff;Sboxi[23] = 0x87;
	Sboxi[24] = 0x34;Sboxi[25] = 0x8e;Sboxi[26] = 0x43;Sboxi[27] = 0x44;Sboxi[28] = 0xc4;Sboxi[29] = 0xde;Sboxi[30] = 0xe9;Sboxi[31] = 0xcb;
	Sboxi[32] = 0x54;Sboxi[33] = 0x7b;Sboxi[34] = 0x94;Sboxi[35] = 0x32;Sboxi[36] = 0xa6;Sboxi[37] = 0xc2;Sboxi[38] = 0x23;Sboxi[39] = 0x3d;
	Sboxi[40] = 0xee;Sboxi[41] = 0x4c;Sboxi[42] = 0x95;Sboxi[43] = 0x0b;Sboxi[44] = 0x42;Sboxi[45] = 0xfa;Sboxi[46] = 0xc3;Sboxi[47] = 0x4e;
	Sboxi[48] = 0x08;Sboxi[49] = 0x2e;Sboxi[50] = 0xa1;Sboxi[51] = 0x66;Sboxi[52] = 0x28;Sboxi[53] = 0xd9;Sboxi[54] = 0x24;Sboxi[55] = 0xb2;
	Sboxi[56] = 0x76;Sboxi[57] = 0x5b;Sboxi[58] = 0xa2;Sboxi[59] = 0x49;Sboxi[60] = 0x6d;Sboxi[61] = 0x8b;Sboxi[62] = 0xd1;Sboxi[63] = 0x25;
	Sboxi[64] = 0x72;Sboxi[65] = 0xf8;Sboxi[66] = 0xf6;Sboxi[67] = 0x64;Sboxi[68] = 0x86;Sboxi[69] = 0x68;Sboxi[70] = 0x98;Sboxi[71] = 0x16;
	Sboxi[72] = 0xd4;Sboxi[73] = 0xa4;Sboxi[74] = 0x5c;Sboxi[75] = 0xcc;Sboxi[76] = 0x5d;Sboxi[77] = 0x65;Sboxi[78] = 0xb6;Sboxi[79] = 0x92;
	Sboxi[80] = 0x6c;Sboxi[81] = 0x70;Sboxi[82] = 0x48;Sboxi[83] = 0x50;Sboxi[84] = 0xfd;Sboxi[85] = 0xed;Sboxi[86] = 0xb9;Sboxi[87] = 0xda;
	Sboxi[88] = 0x5e;Sboxi[89] = 0x15;Sboxi[90] = 0x46;Sboxi[91] = 0x57;Sboxi[92] = 0xa7;Sboxi[93] = 0x8d;Sboxi[94] = 0x9d;Sboxi[95] = 0x84;
	Sboxi[96] = 0x90;Sboxi[97] = 0xd8;Sboxi[98] = 0xab;Sboxi[99] = 0x00;Sboxi[100] = 0x8c;Sboxi[101] = 0xbc;Sboxi[102] = 0xd3;Sboxi[103] = 0x0a;
	Sboxi[104] = 0xf7;Sboxi[105] = 0xe4;Sboxi[106] = 0x58;Sboxi[107] = 0x05;Sboxi[108] = 0xb8;Sboxi[109] = 0xb3;Sboxi[110] = 0x45;Sboxi[111] = 0x06;
	Sboxi[112] = 0xd0;Sboxi[113] = 0x2c;Sboxi[114] = 0x1e;Sboxi[115] = 0x8f;Sboxi[116] = 0xca;Sboxi[117] = 0x3f;Sboxi[118] = 0x0f;Sboxi[119] = 0x02;
	Sboxi[120] = 0xc1;Sboxi[121] = 0xaf;Sboxi[122] = 0xbd;Sboxi[123] = 0x03;Sboxi[124] = 0x01;Sboxi[125] = 0x13;Sboxi[126] = 0x8a;Sboxi[127] = 0x6b;
	Sboxi[128] = 0x3a;Sboxi[129] = 0x91;Sboxi[130] = 0x11;Sboxi[131] = 0x41;Sboxi[132] = 0x4f;Sboxi[133] = 0x67;Sboxi[134] = 0xdc;Sboxi[135] = 0xea;
	Sboxi[136] = 0x97;Sboxi[137] = 0xf2;Sboxi[138] = 0xcf;Sboxi[139] = 0xce;Sboxi[140] = 0xf0;Sboxi[141] = 0xb4;Sboxi[142] = 0xe6;Sboxi[143] = 0x73;
	Sboxi[144] = 0x96;Sboxi[145] = 0xac;Sboxi[146] = 0x74;Sboxi[147] = 0x22;Sboxi[148] = 0xe7;Sboxi[149] = 0xad;Sboxi[150] = 0x35;Sboxi[151] = 0x85;
	Sboxi[152] = 0xe2;Sboxi[153] = 0xf9;Sboxi[154] = 0x37;Sboxi[155] = 0xe8;Sboxi[156] = 0x1c;Sboxi[157] = 0x75;Sboxi[158] = 0xdf;Sboxi[159] = 0x6e;
	Sboxi[160] = 0x47;Sboxi[161] = 0xf1;Sboxi[162] = 0x1a;Sboxi[163] = 0x71;Sboxi[164] = 0x1d;Sboxi[165] = 0x29;Sboxi[166] = 0xc5;Sboxi[167] = 0x89;
	Sboxi[168] = 0x6f;Sboxi[169] = 0xb7;Sboxi[170] = 0x62;Sboxi[171] = 0x0e;Sboxi[172] = 0xaa;Sboxi[173] = 0x18;Sboxi[174] = 0xbe;Sboxi[175] = 0x1b;
	Sboxi[176] = 0xfc;Sboxi[177] = 0x56;Sboxi[178] = 0x3e;Sboxi[179] = 0x4b;Sboxi[180] = 0xc6;Sboxi[181] = 0xd2;Sboxi[182] = 0x79;Sboxi[183] = 0x20;
	Sboxi[184] = 0x9a;Sboxi[185] = 0xdb;Sboxi[186] = 0xc0;Sboxi[187] = 0xfe;Sboxi[188] = 0x78;Sboxi[189] = 0xcd;Sboxi[190] = 0x5a;Sboxi[191] = 0xf4;
	Sboxi[192] = 0x1f;Sboxi[193] = 0xdd;Sboxi[194] = 0xa8;Sboxi[195] = 0x33;Sboxi[196] = 0x88;Sboxi[197] = 0x07;Sboxi[198] = 0xc7;Sboxi[199] = 0x31;
	Sboxi[200] = 0xb1;Sboxi[201] = 0x12;Sboxi[202] = 0x10;Sboxi[203] = 0x59;Sboxi[204] = 0x27;Sboxi[205] = 0x80;Sboxi[206] = 0xec;Sboxi[207] = 0x5f;
	Sboxi[208] = 0x60;Sboxi[209] = 0x51;Sboxi[210] = 0x7f;Sboxi[211] = 0xa9;Sboxi[212] = 0x19;Sboxi[213] = 0xb5;Sboxi[214] = 0x4a;Sboxi[215] = 0x0d;
	Sboxi[216] = 0x2d;Sboxi[217] = 0xe5;Sboxi[218] = 0x7a;Sboxi[219] = 0x9f;Sboxi[220] = 0x93;Sboxi[221] = 0xc9;Sboxi[222] = 0x9c;Sboxi[223] = 0xef;
	Sboxi[224] = 0xa0;Sboxi[225] = 0xe0;Sboxi[226] = 0x3b;Sboxi[227] = 0x4d;Sboxi[228] = 0xae;Sboxi[229] = 0x2a;Sboxi[230] = 0xf5;Sboxi[231] = 0xb0;
	Sboxi[232] = 0xc8;Sboxi[233] = 0xeb;Sboxi[234] = 0xbb;Sboxi[235] = 0x3c;Sboxi[236] = 0x83;Sboxi[237] = 0x53;Sboxi[238] = 0x99;Sboxi[239] = 0x61;
	Sboxi[240] = 0x17;Sboxi[241] = 0x2b;Sboxi[242] = 0x04;Sboxi[243] = 0x7e;Sboxi[244] = 0xba;Sboxi[245] = 0x77;Sboxi[246] = 0xd6;Sboxi[247] = 0x26;
	Sboxi[248] = 0xe1;Sboxi[249] = 0x69;Sboxi[250] = 0x14;Sboxi[251] = 0x63;Sboxi[252] = 0x55;Sboxi[253] = 0x21;Sboxi[254] = 0x0c;Sboxi[255] = 0x7d;

	//

}

/**
 *
 */
int
AESLite::SboxTest(unsigned char *inbyte,unsigned char *key){

	printBytes(inbyte);
	unsigned char * temp = (unsigned char*)malloc(16);
	
	
	for(int i = 0;i<16;i++)
		if(temp[i] != inbyte[i]) return -1;

		
	return 0;
}

/**
 *
 */
unsigned char
AESLite::deger2(int x){
	int drg = 1;
	if (x < 256) return 7;
	while(degerpoly[drg]<(degerpoly[drg-1]^x)) drg++;
	return (unsigned char)(drg+7);
}

/**
 *
 */
unsigned char // multiplication in GF(2^8)
AESLite::multiplication(unsigned char x,unsigned char y){
	if ((y == 0)or(x == 0)) return 0;
	int h,j = y,r = 1;
	while((j%2)==0) {j/=2;r*=2;}
	h = x*r;
	j/=2;
	r*=2;
	while(j>0){
		if ((j%2)!=0) h = h^(x*r);
		j/=2;r*=2;
	}

	int mx = 283 , drg = deger2(h) , drgx = drg - 8;
	while(drg > 7){

		h = h ^ (mx * degerpoly[drgx+9]);		
		drg = deger2(h); drgx = drg - 8;
	}	
	return (unsigned char)h;
}
