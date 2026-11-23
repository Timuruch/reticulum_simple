#include <sys/socket.h>
#include <unistd.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <errno.h>

struct socket_str {
	int sock;

//defined by user
	int port;
	char* ip;

	struct sockaddr_in addr;
};

int init(struct socket_str *s);

int sock_connect(struct socket_str *s);

int sock_recv(struct socket_str *s, uint8_t* data, size_t datalen);

int sock_snd(struct socket_str *s, char* data, size_t datalen);

int sock_clse(struct socket_str *s);
