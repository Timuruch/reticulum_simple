#include <stdio.h>
#include "reticulum.h"
#include "network.h"
#include <pthread.h>

const char* nickname = "ddsoxe";
char* ip = "86.106.182.103";

//protocol defines
#define MAX_PACKET_LEN 500

#define KEYS
//#define DEBUG_INFO
#define PACKET_INFO
#define EXPORT_PATH "./keypairs" 

void print_bytes(uint8_t *l, int s) {
	for (int x = 0;x < s;x++)
		printf("%02x", l[x]);
	printf("\n");
} //change all of the fors to this

void* recieve_handler(void *data) {
	printf("Starting recieve_handler via recieve_thread\n");
	struct socket_str *s = (struct socket_str*) data;

	while (1 && s->sock != -1) {
		uint8_t buffer[MAX_PACKET_LEN+2] = { 0 }; //compensation for HDLC headers
		uint8_t recieved = sock_recv(s, buffer, MAX_PACKET_LEN+2);
	// check for hdlc thingies, and then account for stuff, if not full packet do one more call to complete the header, or make a struct that stores needed amount of bytes and the buffer, and just call for it later and if it is empty just call for 500 MTU.	
		printf("Recieved...");

		if (recieved == -1) printf("Failed to recieve!\n");

#ifdef DEBUG_INFO
		print_bytes((uint8_t*)buffer, (int)recieved);
#endif

		struct ret_packet p;
		analyse_ret_packet(buffer, recieved, &p);

#ifdef PACKET_INFO
		printf("Break\nPacket analysis:\n");

		printf("IFAC: %x\n", p.ifac);
		printf("Header Type: %x\n", p.h_type);
		printf("Context Flag: %x\n", p.c_flag);
		printf("Propagation Type: %x\n", p.prop_type);

		printf("\nPacket Type: %02x\n", p.pack_type);
		printf("Destination Type: %02x\n", p.dest_type);
		printf("Hops: %02x\n", p.hops);

		if (p.h_type == HEADER_1) {
			printf("Address: ");
			print_bytes(p.first_addr, 16);
		}else {
			printf("Transport ID: ");
			print_bytes(p.first_addr, 16);

			printf("Destination Address: ");
			print_bytes(p.second_addr, 16);
		}

		printf("Data: ");
		print_bytes(p.data_raw, (int)p.data_len);
#endif

		if (p.data_type == PATH_REQUEST) {
			printf("Path Request\n");
			printf("Requested dest. hash: ");
			print_bytes(p.req_dest_hash, 16);

			printf("Hub ID: ");
			print_bytes(p.hub_id, 16);

			printf("Request tag: ");
			print_bytes(p.req_tag, 16);

			//if my dest send announce
		}else if (p.data_type == ANNOUNCE) {
			printf("Announce\n");

			printf("PUBKEY: ");
			print_bytes(p.pubkey, 64);

			printf("Name SHA: ");
			print_bytes(p.name_sha, 10);

			if (p.signature_pass)
				printf("Signature check passed!\n");
			else
				printf("Signature check failed!\n");
		}
	}

	printf("Closing socket...");

	if (sock_clse(s) == -1) printf("Failed!\n");
	else printf("Success!\n");

	return NULL;
}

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
	print_bytes(i.keys.x_pk.pk, 32);

	printf("Ed25519 pub.: ");
	print_bytes(i.keys.ed_pk.pk, 32);

	printf("X25519 priv.: ");
	print_bytes(i.keys.x_sk.sk, 32);

	printf("Ed25519 prv.: ");
	print_bytes(i.keys.ed_sk.sk, 64);

#endif

	if (gen_identity(&i)) {
		perror("Failed to generate identity.");
		return -1;
	}

	printf("\nFull SHA-256: ");
	print_bytes(i.full_sha, 32);

	printf("Identity: ");
	print_bytes(i.identity, 16);

#ifdef KEYS
	printf("PUBKEY:  ");
	print_bytes(i.pubkey, 64);
#endif

	struct destination ddsoxe_dest;
	ddsoxe_dest.name = NULL;

	ddsoxe_dest.name = malloc(strlen(nickname));
	memcpy(ddsoxe_dest.name, nickname, strlen(nickname));
	ddsoxe_dest.n_len = strlen(nickname);
	ddsoxe_dest.ident = &i;
	
	gen_destination(&ddsoxe_dest);

	printf("\nDest.: ");
	print_bytes(ddsoxe_dest.destination_hash, 16);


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
	print_bytes(pk.data, pk.length);
#endif 

//time to generate a socket conn here and send the stuff

	printf("\nTrying to connect!...");

	struct socket_str s;
	s.port = 4242;
	s.ip =  ip;

	if (init(&s) == -1) printf("\nFailed to init socket\n");
	if (sock_connect(&s) == -1) printf("Failed to connect\n");
	printf("Connected\n");
	printf("Sending planned announce...");

	if (sock_snd(&s, pk.data, pk.length) == -1) printf("Failed to send announce\n");
	printf("Sent!\n");

//need to make a thread which is monitoring stuff
/*
	uint8_t buffer[MAX_PACKET_LEN+2] = { 0 }; //+2 for delimiters
	ssize_t recieved = sock_recv(&s, buffer, MAX_PACKET_LEN);
	
	printf("Recieved!\n\n");

	if (recieved == -1) printf("Failed to recieve\n");

	if (sock_clse(&s) == -1) printf("Failed to close\n");

#ifdef DEBUG_INFO
	print_bytes((uint8_t *)buffer, (int)recieved);
#endif
	struct ret_packet p;
	analyse_ret_packet(buffer, recieved, &p, &ddsoxe_dest);

#ifdef PACKET_INFO
	printf("Packalyse: \n");

	printf("Ifac: %x\n", p.ifac);
	printf("Header Type: %x\n", p.h_type);
	printf("Context Flag: %x\n", p.c_flag);
	printf("Propagation type: %x\n", p.prop_type);


	printf("\nPacket type: %02x\n", p.pack_type);
	printf("Dest type: %02x\n", p.dest_type);
	printf("Hops: %02x\n", p.hops);

	
	if (p.h_type == HEADER_1) {
		printf("Addr: ");
		print_bytes(p.first_addr, 16);
	}else {
		printf("Transport ID: ");
		print_bytes(p.first_addr, 16);

		printf("Dest Addr: ");
		print_bytes(p.second_addr, 16);
	}

	printf("Data:");
	print_bytes(p.data_raw, (int)p.data_len);

	if (p.data_type == PATH_REQUEST) {
		printf("\nPath request\n");
		printf("Requested dest. hash: ");
		print_bytes(p.req_dest_hash, 16);

		printf("Hub ID: ");
		print_bytes(p.hub_id, 16);
		
		printf("Request tag: ");
		print_bytes(p.req_tag, 16);

		//theoretically if my destination i need to send special announce
		//maybe later
	}else if (p.data_type == ANNOUNCE) {
		printf("\nAnnounce\n");

		printf("Pubkey: ");
		print_bytes(p.pubkey, 64);

		printf("Name SHA: ");
		print_bytes(p.name_sha, 10);

		if (p.signature_pass)
			printf("Signature check passed!");
		else
			printf("Signature check failed!");
	}
#endif */

	free(msg.data);	
	free(i.keys.file);
	printf("Freeing msg.data && i.keys.file\n");

	pthread_t recieve_thread;

	pthread_create(&recieve_thread, NULL, recieve_handler, (void*)&s);

	pthread_join(recieve_thread, NULL);
	printf("Joined thread!\n");

	free(ddsoxe_dest.name);
	exit_lc();
	return 0;
}
