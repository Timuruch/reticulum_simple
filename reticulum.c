#include "reticulum.h"

int init_lc() {
	if (lc_init(LC_INIT_NON_PQC_ENABLED)) return -1;
	return 0;
}

void exit_lc() {
	lc_exit(0);
}

int gen_xed_keypair(struct keypair *kp) {
	if (lc_x25519_keypair(&kp->x_pk, &kp->x_sk, lc_seeded_rng)) return EAGAIN;
	if (lc_ed25519_keypair(&kp->ed_pk, &kp->ed_sk, lc_seeded_rng)) return EAGAIN;
	return 0;
}

int get_hash(uint8_t hash[32], void* in, size_t len) {
	LC_SHA256_CTX_ON_STACK(ctx);
	if (lc_hash_init(ctx)) return EAGAIN;

	lc_hash_update(ctx, in, len);
	lc_hash_final(ctx, hash);

	return 0;
}

int gen_identity(struct identity *ident) {
	memcpy(ident->pubkey, ident->keys.x_pk.pk, 32);
	memcpy(ident->pubkey+32, ident->keys.ed_pk.pk, 32);

	if (get_hash(ident->full_sha, &ident->pubkey, 64)) return EAGAIN;

	memcpy(ident->identity, ident->full_sha, 16);
	
	return 0;
}

int gen_destination(struct destination *dest) {
	if (dest->name == NULL) return ENOENT;

	if (get_hash(dest->name_sha, dest->name, dest->n_len)) return EAGAIN;

	uint8_t name_dentity[26]; //mixture of name and identity

	memcpy(name_dentity, dest->name_sha, 10);
	memcpy(name_dentity+10, dest->ident->identity, 16);

	if (get_hash(dest->full_sha, name_dentity, 26)) return EAGAIN;

	memcpy(dest->destination_hash, dest->full_sha, 16);

	return 0;
}

int gen_announce(struct destination *dest, struct message *msg) {
//without RATCHET ANNOUNCE PACKET's data is always 64B (pubkey) +
//10B (name_hash) + 10B (rand_hash) + 64B (signature) = 84 + 64 (148B)

	msg->data = malloc(148);
	if (msg->data == NULL) return ENOMEM;
	memcpy(msg->data, dest->ident->pubkey, 64);
	memcpy(msg->data+64, dest->name_sha, 10);

	//gen random 
	uint8_t rand[10]; //rand blob with time
	if (getrandom(rand, 10, GRND_NONBLOCK) != 10) {
		free(msg->data);
		return EAGAIN;
	}

	uint64_t t = (uint64_t) time(NULL);
	for (int x = 0;x < 5;x++)
		rand[9-x] = (uint8_t)(t >> (x * 8));

	memcpy(msg->data+74, rand, 10);

	uint8_t data_to_sign[100];
	memcpy(data_to_sign, dest->destination_hash, 16);
	memcpy(data_to_sign+16, msg->data, 84);

	struct lc_ed25519_sig sig;
	if (lc_ed25519_sign(&sig, data_to_sign, 100, &dest->ident->keys.ed_sk, lc_seeded_rng)) return EAGAIN;

	memcpy(msg->data+84, sig.sig, 64);
	
	msg->length = 148;
	msg->flags = 0x01; //announce


	return 0;
}

void key_calc (void* addr, uint8_t line[69], int len) {
	uint8_t buffer;
	uint8_t* key = (uint8_t *) addr;

	for (int x = 0;x < len;x++) {
		uint8_t c = line[4+x];
		if (!((x+1) % 2)) {
			buffer += ( c > '9') ? c - 'a' + 10 : c - '0';
			key[(x-1)/2] = buffer;
			//memcpy(key+((x-1)/2), buffer, 1);
			buffer = 0;
		}else {
			//16 is the magical number
			buffer = ( c > '9') ? c - 'a' + 10 : c - '0';
			buffer *= 16;
		}
	}

}

int extract_txt_keypair(struct keypair *kp) {
	FILE *ptr;
	ptr = fopen(kp->file, "r");

	if (ptr == NULL)
		return ENOMEM;

	//4 chars offset for readability

	for (int x = 0;x < 4;x++) {	
		char  line[164];
		fgets(line, sizeof(line), ptr);

		uint8_t key[64];
		if (x == 3) key_calc((void *)&key, line, 128);
		else key_calc((void *)&key, line, 64);

		if (x == 0) memcpy(kp->x_pk.pk, key, 32);
		if (x == 1) memcpy(kp->ed_pk.pk, key, 32);
		if (x == 2) memcpy(kp->x_sk.sk, key, 32);
		if (x == 3) memcpy(kp->ed_sk.sk, key, 64);
	}

	fclose(ptr);
	return 0;	
}

int gen_packet(struct packet *pk) {
	//this engine supports only one dest addr 
	//for now

	uint8_t *header_buffer = malloc(19);
	if (header_buffer == NULL) return ENOMEM;

	if (pk->msg->flags == 0x01) { //announce
		header_buffer[0] = 0x01;
		header_buffer[1] = 0x0;
		memcpy(header_buffer+2, pk->destination_hash, 16);
		header_buffer[19] = 0x0;
		
		//copying the data to new buffer
		pk->length = 19 + pk->msg->length;
		pk->data = malloc(pk->length);

		if (pk->data == NULL){
			free(header_buffer);
			return ENOMEM;
		}

		memcpy(pk->data, header_buffer, 19);
		memcpy(pk->data+19, pk->msg->data, pk->msg->length);
	}
	
	free(header_buffer);
	return 0;
}

int check_plain_data(struct ret_packet *p) {
	uint8_t rpath_addr[16] = {
		0x6b, 0x9f, 0x66, 0x01,
		0x4d, 0x98, 0x53, 0xfa,
		0xab, 0x22, 0x0f, 0xba,
		0x47, 0xd0, 0x27, 0x61
	};

	for (int x = 0;x < 16;x++) {
		if (rpath_addr[x] != p->first_addr[x]) return 5;
	}

	//prove whether i have a table for requested addr
	
	memcpy(p->req_dest_hash, p->data_raw, 16);
	memcpy(p->hub_id, p->data_raw+16, 16);
	memcpy(p->req_tag, p->data_raw+32, 16);

	return PATH_REQUEST;
}

int check_announce(struct ret_packet *p) {
//64 pubkey, 10 name_sha, 5 rand blob, 5 time
	
	//uint8_t data_to_prove[100
	memcpy(p->pubkey, p->data_raw, 64);
	memcpy(p->name_sha, p->data_raw+64, 10);
	p->signature_pass = 0x1;


	return ANNOUNCE;
}

int analyse_ret_packet(uint8_t b[502], ssize_t l, struct ret_packet *p) {
	//need to account for deliimiters 0x7e start and end
	uint8_t buffer[500];
	ssize_t len = l - 2;

	memcpy(buffer, b+1, len);	

	p->header = buffer[0];
	p->hops = buffer[1];

	p->ifac = (p->header >> 7) & 1; //check for IFAC
	p->h_type = (p->header >> 6) & 1; //check for header_types
	p->c_flag = (p->header >> 5) & 1; //check for context_flag
	p->prop_type = (p->header >> 4) & 1; //check for propagation_flag
	p->dest_type = (p->header >> 2) & 0x3;
	p->pack_type = (p->header >> 0) & 0x3;

	//read out the destination, proof whether it is urs, if not forget bout it
	memcpy(p->first_addr, buffer+2, 16);
	if (p->h_type == HEADER_2) memcpy(p->second_addr, buffer+18, 16);  

	//for now second addr is not used, so good luck

	p->context = (p->h_type == HEADER_1) ? buffer[18] : buffer[34];

	//analysing of data... ig
	p->data_len = (p->h_type == HEADER_1) ? len - 19: len - 35;
	p->data_raw = malloc(p->data_len);

	if (p->data_raw == NULL) return ENOMEM;

	if (p->h_type == HEADER_1) memcpy(p->data_raw, buffer+19, p->data_len);
	else memcpy(p->data_raw, buffer+35, p->data_len);

	if (p->dest_type == DEST_SINGLE) {
		if(p->pack_type == PACKET_ANNOUNCE) {
			p->data_type = check_announce(p);
		} 
	} else if (p->dest_type == DEST_GROUP) {
		return 0;
	} else if (p->dest_type == DEST_PLAIN) {
		if (p->pack_type == PACKET_DATA) {
			p->data_type = check_plain_data(p);
		}
		return 0;
	} else if (p->dest_type == DEST_LINK) {
		return 0;
	}

	return 0;
}
