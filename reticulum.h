#include <leancrypto.h>
#include <stdint.h>

struct keypair {
	struct lc_x25519_sk x_sk; //Encryption
	struct lc_x25519_pk x_pk; //

	struct lc_ed25519_sk ed_sk; //Signing
	struct lc_ed25519_pk ed_pk; //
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
	uint8_t name_sha[LC_SHA256_SIZE_DIGEST]; //hash of the name 
	uint8_t full_sha[LC_SHA256_SIZE_DIGEST]; //hash of name || ident
	uint8_t destination_hash[16]; //truncated full_sha of name || ident
};

int init_lc();

void exit_lc();

int gen_xed_keypair(struct keypair *kp); //to generate a keypair

int gen_identity(struct identity *ident); //to generate an identity

int gen_destination(struct destination *dest);
