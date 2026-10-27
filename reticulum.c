#include "reticulum.h"

int init_lc() {
	if (lc_init(LC_INIT_NON_PQC_ENABLED)) return -1;
	return 0;
}

void exit_lc() {
	lc_exit(0);
}

int gen_xed_keypair(struct keypair *kp) {
	if (lc_x25519_keypair(&kp->x_pk, &kp->x_sk, lc_seeded_rng)) return -1;
	if (lc_ed25519_keypair(&kp->ed_pk, &kp->ed_sk, lc_seeded_rng)) return -1;
	return 0;
}

int get_hash(uint8_t hash[32], void* in) {
	LC_SHA256_CTX_ON_STACK(ctx);
	if (lc_hash_init(ctx)) return -1;

	lc_hash_update(ctx, in, sizeof(in));
	lc_hash_final(ctx, hash);

	return 0;
}

int gen_identity(struct identity *ident) {
	memcpy(ident->pubkey, ident->keys.x_pk.pk, 32);
	memcpy(ident->pubkey+32, ident->keys.ed_pk.pk, 32);

	if (get_hash(ident->full_sha, &ident->pubkey)) return -1;

	memcpy(ident->identity, ident->full_sha, 16);
	
	return 0;
}

int gen_destination(struct destination *dest) {
	if (get_hash(dest->name_sha, dest->name)) return -1;

	uint8_t name_dentity[26]; //mixture of name and identity

	memcpy(name_dentity, dest->name_sha, 10);
	memcpy(name_dentity, dest->ident->identity, 16);

	if (get_hash(dest->full_sha, name_dentity)) return -1;

	memcpy(dest->destination_hash, dest->full_sha, 16);

	return 0;
}
