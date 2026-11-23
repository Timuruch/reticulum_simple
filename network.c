#include "network.h"

int init(struct socket_str *s) {
	s->sock = socket(AF_INET, SOCK_STREAM, 0);

	if (s->sock == -1) return EBUSY; //failed to open socket
	
	s->addr.sin_family = AF_INET;
	s->addr.sin_port = htons(s->port);
	s->addr.sin_addr.s_addr = inet_addr(s->ip);
}

int sock_connect(struct socket_str *s) {
	if (connect(s->sock, (struct sockaddr*)&s->addr, sizeof(s->addr))) return EAGAIN;
}

int sock_recv(struct socket_str *s, uint8_t* data, size_t datalen) {
	ssize_t recived = recv(s->sock, (void*)data, datalen, 0);
	return recived;
}

int sock_snd(struct socket_str *s, char* data, size_t datalen) {
	ssize_t sent = send(s->sock, data, datalen, 0);
	return sent;
}

int sock_clse(struct socket_str *s) {
	close(s->sock);
	s->sock = -1;
}
