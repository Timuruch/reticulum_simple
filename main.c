#include <stdio.h>
#include "reticulum.h"
#include "network.h"
#include <string.h>

const char* nickname = "ddsoxe";
char* ip = "86.106.182.103";

#define KEYS
#define DEBUG_INFO
#define EXPORT_PATH "./keypairs" 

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

	printf("\n\nFull SHA-256: ");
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

	ddsoxe_dest.name = malloc(strlen(nickname));
	memcpy(ddsoxe_dest.name, nickname, strlen(nickname));
	ddsoxe_dest.n_len = strlen(nickname);
	ddsoxe_dest.ident = &i;
	
	gen_destination(&ddsoxe_dest);

	printf("\nDest.: ");
	for(int x = 0;x < 16;x++) 
		printf("%02x", ddsoxe_dest.destination_hash[x]);

	printf("\n");

	struct message msg;

	gen_announce(&ddsoxe_dest, &msg);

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
#ifdef DEBUG_INFO
	for (int x = 0;x < pk.length;x++)
		printf("%02x", pk.data[x]);
	printf("\n");
#endif 

//time to generate a socket conn here and send the stuff
	
	printf("\nSending stuff to the server!\n\nResponse:");

	struct socket_str s;
	s.port = 4242;
	s.ip =  ip;

	if (init(&s) == -1) printf("\nFailed to init socket\n");
	if (sock_connect(&s) == -1) printf("Failed to connect\n");

	if (sock_snd(&s, pk.data, pk.length) == -1) printf("Failed to send announce\n");

	char buffer[256] = { 0 };
	int recieved = sock_recv(&s, buffer, 256);
	if (recieved == -1) printf("Failed to recieve\n");

	if (sock_clse(&s) == -1) printf("Failed to close\n");

#ifdef DEBUG_INFO
	for (int x = 0;x < recieved;x++)
		printf("%02x", (uint8_t)buffer[x]);
	printf("\n\n");
#endif

	free(msg.data);	
	free(i.keys.file);
	free(ddsoxe_dest.name);
	exit_lc();
	return 0;
}
