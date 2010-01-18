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
		
	
	private :

		int ps_Coding(unsigned char *inbyte, unsigned char *outbyte,unsigned char **cle);
		int ps_Decoding(unsigned char *inbyte, unsigned char *outbyte,unsigned char **cle);
		

		void init();

		void AddRoundKeys(unsigned char *inbyte,unsigned char *cle); // transformation (pour le chiffrement et le déchiffrement) qui ajoute une clé de tour (Round key) au bloc courant (les clés de l'AES sont de 128 bits).

		void MixColumns(unsigned char *inbyte); // transformation qui permute les colonnes d'un bloc lors du chiffrement.

		void RotWord(unsigned char *inbyte); // fonction utilisée par la routine d'expansion de la clé qui applique à un mot de 4 octets une permutation circulaire.

		void ShiftRows(unsigned char *inbyte); // transformation qui applique des permutations circulaires aux trois dernières lignes du bloc lors du chiffrement.

		void SubBytes(unsigned char *inbyte); // transformation qui opère une substitution non linéaire de chaque octet du bloc en utilisant une table (S-box) lors du chiffrement.
		void SubWord(unsigned char *inbyte); // fonction utilisée par la routine d'expansion de la clé qui prend un mot en entrée et applique à ses 4 octets une substitution non linéaire (S-box).

		void Xorword(unsigned char *inbyte,unsigned char* Rco);

		void InvMixColumns(unsigned char *inbyte);
		void InvShiftRows(unsigned char *inbyte);
		void InvSubBytes(unsigned char *inbyte);

		void printBytes(unsigned char *inbyte);

		unsigned char deger2(int x);
		unsigned char multiplication(unsigned char x,unsigned char y);

		char* K; // la clé de chiffrement.
		int Nb;  // nombre de colonnes (mots de 32 bits) du bloc. Pour notre AESLite, Nb = 4.
		int Nk;  // nombre de mots de 32 bits dans la clé de chiffrement. Pour l'AES, Nk = 4, 6 ou 8 ; dans notre cas, on se limite à Nk = 4.
		int Nr;  // nombre de tours, fonction de Nb et Nk. Pour l'AES, Nr = 10, 12 ou 14 ; dans notre cas, Nr = 10.
		unsigned char * Rcon; // table de constantes.	
		unsigned char *Sbox; // table S-box
		unsigned char *Sboxi; // table S-box inverse
		int *degerpoly;
		int *mul2;
};
