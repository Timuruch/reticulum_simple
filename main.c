#include <stdio.h>
#include "reticulum.h"

int main() {
	if (init_lc()) {
		perror("Failed to init leancrypto.");
		return -1;
	}

	struct identity i;
	
	if (gen_xed_keypair(&i.keys)) {
		perror("Failed to generate X25519 and Ed25519 Keypairs.");
		return -1;
	}


	printf("X25519 pub.:  ");
	for (int x = 0;x < 16;x++)
		printf("%02x", i.keys.x_pk.pk[x]);

	printf("\nEd25519 pub.: ");
	for (int x = 0;x < 16;x++)
		printf("%02x", i.keys.ed_pk.pk[x]);

	if (gen_identity(&i)) {
		perror("Failed to generate identity.");
		return -1;
	}


	printf("\nIdentity: ");
	for (int x = 0;x < 16;x++)
		printf("%02x", i.identity[x]);


	printf("\nPUBKEY:  ");
	for (int x = 0;x < 32;x++)
		printf("%02x", i.pubkey[x]);

	struct destination ddsoxe_dest;
	ddsoxe_dest.name = malloc(1);
	memcpy(ddsoxe_dest.name, "ddsoxe", 6);
	ddsoxe_dest.ident = &i;
	
	gen_destination(&ddsoxe_dest);

	printf("\nDest.: ");
	for(int x = 0;x < 16;x++) 
		printf("%02x", ddsoxe_dest.destination_hash[x]);

	printf("\n");

	exit_lc();
	return 0;
}
