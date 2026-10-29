#include <stdio.h>
#include "reticulum.h"
#include <string.h>

const char* nickname = "ddsoxe";

#define KEYS
#define EXPORT_PATH "./keypairs" 
//#define MORE_INFO

int main() {
	if (init_lc()) {
		perror("Failed to init leancrypto.");
		return -1;
	}

	struct identity i;
#ifndef EXPORT_PATH
	if (gen_xed_keypair(&i.keys)) {
		perror("Failed to generate X25519 and Ed25519 Keypairs.");
		return -1;
	}
#else
	size_t len = strlen(EXPORT_PATH);
	i.keys.file = malloc(1 * len);
	memcpy(i.keys.file, EXPORT_PATH, len);
	i.keys.len = len;
	
	if (extract_txt_keypair(&i.keys)) {
		perror("Failed to extract keys from provided filepath.");
		return -1;
	}
#endif

#ifdef KEYS
	printf("X25519 pub.:  ");
	for (int x = 0;x < 32;x++)
		printf("%02x", i.keys.x_pk.pk[x]);

	printf("\nEd25519 pub.: ");
	for (int x = 0;x < 32;x++)
		printf("%02x", i.keys.ed_pk.pk[x]);

	printf("\nX25519 priv.: ");
	for (int x = 0;x < 32;x++)
		printf("%02x", i.keys.x_sk.sk[x]);

	printf("\nEd25519 prv.: ");
	for (int x = 0;x < 64;x++)
		printf("%02x", i.keys.ed_sk.sk[x]);

#endif
	if (gen_identity(&i)) {
		perror("Failed to generate identity.");
		return -1;
	}

	printf("\nFull SHA-256: ");
	for (int x = 0;x < 32;x++)
		printf("%02x", i.full_sha[x]);

	printf("\nIdentity: ");
	for (int x = 0;x < 16;x++)
		printf("%02x", i.identity[x]);

#ifdef KEYS
	printf("\nPUBKEY:  ");
	for (int x = 0;x < 64;x++)
		printf("%02x", i.pubkey[x]);
#endif

	struct destination ddsoxe_dest;
	ddsoxe_dest.name = NULL;

//#ifndef EXPORT_PATH
	ddsoxe_dest.name = malloc(strlen(nickname));
	memcpy(ddsoxe_dest.name, nickname, strlen(nickname));
	ddsoxe_dest.n_len = strlen(nickname);
//#endif
	ddsoxe_dest.ident = &i;
	
	gen_destination(&ddsoxe_dest);

	printf("\nDest.: ");
	for(int x = 0;x < 16;x++) 
		printf("%02x", ddsoxe_dest.destination_hash[x]);

	printf("\n");

	struct message msg;

	gen_announce(&ddsoxe_dest, &msg);

#ifdef MORE_INFO
 	for (int x = 0;x < msg.length;x++)
		printf("%02x",msg.data[x]);	

	printf("\n");
#endif

	//prepping the shit...
	struct packet pk;
	memcpy(pk.destination_hash, ddsoxe_dest.destination_hash, 16); 
	pk.msg = &msg;

	if (gen_packet(&pk)) {
		perror("Failed to generated packet.");

		free(msg.data);
		free(i.keys.file);
		free(ddsoxe_dest.name);

		return -1;
	}	

	for (int x = 0;x < pk.length;x++)
		printf("%02x", pk.data[x]);
	printf("\n");

	free(msg.data);	
	free(i.keys.file);
	free(ddsoxe_dest.name);
	exit_lc();
	return 0;
}
