#include <stdio.h>
#include "aeslite.h"


int main(int argc,char ** argv,char ** larg)
{	
	printf("AES Lite (TM) Test Code \n");
	AESLite * a = new AESLite();
	printf(" LL ^^\n");
	unsigned char bloc[16] = {	14,14,14,14,
				 	00,00,00,00,
					00,00,00,00,
					00,00,00,00};

	unsigned char *blocoutc = (unsigned char*)malloc(16);
	unsigned char *blocoutd = (unsigned char*)malloc(16);

	unsigned char key[16] = {	22,30,14,56,
					14,1,61,78,
					136,87,69,64,
					30,41,63,78};
	
	printf("Key generation \n");

	unsigned char ** cle = (unsigned char **)malloc( 44*sizeof( unsigned char* ) );
	
	for(int i = 0;i<44;i++) cle[i] = (unsigned char*)malloc(16);

	a->key_get(key,cle,4);
	
	unsigned char ** cle2 = (unsigned char**) malloc(44*sizeof(unsigned char *));

	for(int i = 0;i<44;i++){ cle2[i] = (unsigned char*)malloc(16);
		memcpy(cle2[i],cle[i],16);
	}

	printf("Test block (1) : \n{ ");

	int i = 1;
	for(;i<17;i++) { printf("%d ,",bloc[i-1]); if (i%4 ==0) printf("\n"); }
	printf("}\n");

	a->Test_coding(bloc,blocoutc,cle);

	printf("Result block (1) : \n{ ");

	for(i=1;i<17;i++) { printf("%d ,",blocoutc[i-1]); if (i%4 ==0) printf("\n"); }
	printf("}\n");

	a->Test_decoding(blocoutc,blocoutd,cle2);

	printf("Result block (1).1 : \n{ ");

	for(i=1;i<17;i++) { printf("%d ,",blocoutd[i-1]); if (i%4 ==0) printf("\n"); }
	printf("}\n");
/*
	if(a->SboxTest(bloc,key) == -1) printf("Error :D\n");
	else printf("no error :p\n");
*/
	for(i=0;i<44;i++){ free(cle[i]); free(cle2[i]); }
	free(cle);
	free(cle2);
	free(blocoutc);
	free(blocoutd);
	delete a;

	return 0;
}
