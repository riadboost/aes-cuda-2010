
/*
	Fonction kernel de codage de l'AES : 
		Cette fonction exécute 32 warps de 16 bytes par bloc, 
		donc chaque warp code un bloc, de façon que les 16 threads codent les bytes en parallèle. 
		
*/



/************************************************************
 *		Degré 
 *	@param degerpoly : table des degrés du polynôme
 *      @return le degré 	
 ************************************************************/
__device__ unsigned char
deger2(int x,int *degerpoly){
	int drg = 1;
	if (x < 256) return 7;
	while(degerpoly[drg]<(degerpoly[drg-1]^x)) drg++;
	return (unsigned char)(drg+7);
}

/**
 *
 */
__device__ unsigned char // fait la multiplication dans G28
multiplication(unsigned char x,unsigned char y,int *degerpoly){
	
	if ((y == 0)or(x == 0)) return 0;

	int h,j = y,r = 1;

	while((j%2)==0) {j/=2;r*=2;}

	h = x*r;
	j/=2;
	r*=2;

	while(j>0){
		if ((j%2)!=0) h = h^(x*r);
		j/=2;
		r*=2;
	}

	int mx = 283 , drg = deger2(h) , drgx = drg - 8;

	while(drg > 7){

		h = h ^ (mx * degerpoly[drgx+9]);		
		drg = deger2(h,degerpoly); 
		drgx = drg - 8;

	}	

	return (unsigned char)h;
}

/********************************************************
 *      Add Round Key
 *  @param outbyte : les données 
 *  @param cle     : la clé à ajouter aux données 
 *  @param warp    : le numéro du warp
 ********************************************************/
__device__ void
AddRoundKeys(unsigned char *outbyte,unsigned char * cle,int warp){

	// les 16 bytes sont ajoutés en même temps 

	int row = threadIdx.y, col = threadIdx.x;

	output[warp * 16 + row * 4 + col ] = (unsigned char)(outbyte[ warp*16 + row*4 + col ] ^ cle[col]);
}

/*********************************************************
 *            Sub Bytes
 *	@param outbyte : les données
 *	@param warp : le numéro du warp
 *     	@param Sbox : la table de substitution 
 *********************************************************/
__device__ void
SubBytes(unsigned char * outbyte,int warp,unsigned char *Sbox){
	outbyte[ warp*16 + threadIdx.x ] = Sbox[ inbyte[ warp*16 + threadIdx.x ] ];
}

/*********************************************************
 *          Shift Rows
 *	@param outbyte : les données
 *	@param warp : le numéro du warp
 **********************************************************/
__device__ void
ShiftRows(unsigned char * outbyte,int warp){

	__shared__ unsigned char work[16];

	int row = threadIdx.x , col = threadIdx.y;
	work[row*4+col] = outbyte[ warp*16 + row*4 + ((col+row))%Nb)];
	// une synchronisation 
	
	outbyte[ warp*16 + row*4 + col ] = work[row*4 + col];
}

/*********************************************************
 *          MixColumns
 *	@param outbyte : les données
 *	@param warp : le numéro du warp
 *      @param Mul : la table de multiplication 
 **********************************************************/
__device__ void
MixColumns(unsigned char * outbyte, int warp , unsigned char * MulBox,int * degerpoly){
	
	__shared__ unsigned char work[16];
	int col = threadIdx.x,row = threadIdx.y;
	
	work[ row * 4 + col] = (unsigned char)( multiplication(MulBox[row * 4 ],outbyte[ warp * 16 + col ],degerpoly) ^ 
						multiplication(MulBox[row * 4 + 1],outbyte[warp * 16 + col + 4],degerpoly) ^ 
						multiplication(MulBox[row * 4 + 2],outbyte[warp * 16 + col + 8 ],degerpoly) ^ 
						multiplication(MulBox[row * 4 + 3],outbyte[ warp * 16 + col+ 12 ],degerpoly)
						);
	// une synchronisation
	
	outbyte[warp * 16 + row * 4 + col ] = work[ row * 4 + col ];
		
}

/********************************************************
 *	Kernel Coding
 *  @param inbyte  : les données à coder
 *  @param outbyte : les données cryptées 
 *  @param cle     : la clé de codage 
 *********************************************************/
__globla__ void
k_Coding(unsigned char *inbyte, unsigned char *outbyte,unsigned char**cle,unsigned char * Sbox,int * degerpoly){

 	// la première étape : ajout de la clé (rajouter le numéro de warp)
	Dim3 call4x4fois = Dim3(4,4);
	int call16fois = 16;

	AddRoundKeys<<<1,call4x4fois>>>(outbyte,cle[0],warp);
	
	for(int tour = 1;tour <Nr;tour++){	// AESlite Tour

		// étape : substitution des bytes
		SubBytes<<<1,call16fois(outbyte,warp,Sbox); // 1
	
		// étape : décalage des bytes
		ShiftRows<<<1,call16fois>>>(outbyte,warp); // 2

		// étape : multiplication des bytes 
		MixColumns<<<1,call4x4fois(outbyte,warp,MulBox,degerpoly); // 3				

		// étape : ajout de la prochaine clé
		AddRoundKeys<<<1,call4x4fois>>>(outbyte,cle[tour],warp); // 0
	}
	
	SubBytes<<<1,call16fois>>>(outbyte,warp,Sbox); // 1	

	ShiftRows<<<1,call16fois>>>(outbyte,warp); // 2	

	AddRoundKeys<<<1,call4x4fois>>>(outbyte,cle[Nr],warp); //0
}


