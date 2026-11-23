#include <leancrypto.h>
#include <stdint.h>
#include <sys/random.h>
#include <time.h>
#include <stdlib.h>
#include <errno.h>

//important protocol deffinitions
#define IFAC_OPEN 0
#define IFAC_AUTH 1

#define HEADER_1 0
#define HEADER_2 1

#define CONTEXT_UNSET 0
#define CONTEXT_SET 1

#define PROPAGATION_BROADCAST 0
#define PROPAGATION_TRANSPORT 1

#define DEST_SINGLE 0
#define DEST_GROUP 1
#define DEST_PLAIN 2
#define DEST_LINK 3

#define PACKET_DATA 0
#define PACKET_ANNOUNCE 1
#define PACKET_LINK_REQ 2
#define PACKET_PROOF 3

//func check defines
#define PATH_REQUEST 0x0
#define ANNOUNCE 0x1

struct keypair {
	struct lc_x25519_sk x_sk; //Encryption
	struct lc_x25519_pk x_pk; //

	struct lc_ed25519_sk ed_sk; //Signing
	struct lc_ed25519_pk ed_pk; //
				    
	char *file; //used only for extraction of the keys
	size_t len; //used only for keys extraction
};

struct identity {
	struct keypair keys;

	uint8_t pubkey[64]; //x + ed pubs
	uint8_t full_sha[LC_SHA256_SIZE_DIGEST]; //full 256 bit sha, pubkey
	uint8_t identity[16]; //truncated full sha, 128 bit
};

struct destination {
	struct identity *ident;

	char *name; //name used to hash
	size_t n_len; //len of the name
		      
	uint8_t name_sha[LC_SHA256_SIZE_DIGEST]; //hash of the name 
	uint8_t full_sha[LC_SHA256_SIZE_DIGEST]; //hash of name || ident
	uint8_t destination_hash[16]; //truncated full_sha of name || ident
};

struct message {
	//used as a template for packet creation...
	uint8_t *data;
	uint16_t length;

	int flags; //just use packet type of reticulum network stack 
};

struct packet {
	uint8_t destination_hash[16];

	struct message *msg;

	uint8_t *data;
	uint16_t length;
};

struct ret_packet {
	uint8_t header;
	uint8_t hops;
	uint8_t first_addr[16];
	uint8_t second_addr[16];

	uint8_t context;

	uint8_t *data_raw;
	size_t data_len;

	//flags for the headers and stuff (no more raw data)
	
	uint8_t ifac;
	uint8_t h_type;
	uint8_t c_flag;
	uint8_t prop_type;
	uint8_t dest_type;
	uint8_t pack_type;

	//function flag
	uint8_t data_type;


	//function data (path_req)
	uint8_t req_dest_hash[16];
	uint8_t hub_id[16];
	uint8_t req_tag[16];

	//function data (announce)
	uint8_t pubkey[64];
	uint8_t name_sha[10];
	uint8_t signature_pass;
	
	//please note funciton flags and data are used only for Packanalyse
};

int init_lc();

void exit_lc();

int gen_xed_keypair(struct keypair *kp); //to generate a keypair

int gen_identity(struct identity *ident); //to generate an identity

int gen_destination(struct destination *dest);

int gen_announce(struct destination *dest, struct message *msg);

int extract_txt_keypair(struct keypair *kp);

int gen_packet(struct packet *pk);

int analyse_ret_packet(uint8_t b[502], ssize_t l, struct ret_packet *p);
