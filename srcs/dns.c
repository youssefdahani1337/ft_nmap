#include "../includes/ft_nmap.h"

/* Bonus --dns: write the DNS information of one target in buf.
** IP -> name (reverse DNS), and name -> all its IPv4 addresses. */
void	get_dns_info(const t_target *target, char *buf, size_t size)
{
	struct sockaddr_in	sa;
	struct in_addr		ip;
	struct addrinfo		hints, *res, *cur;
	char				name[NI_MAXHOST], addr[INET_ADDRSTRLEN];
	size_t				len;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr = target->addr;
	if (getnameinfo((struct sockaddr *)&sa, sizeof(sa), name, sizeof(name), NULL, 0, NI_NAMEREQD) != 0)
		snprintf(name, sizeof(name), "not found");
	snprintf(buf, size, "Reverse DNS : %s\n", name);

	/* The user typed an address, not a name: there is nothing more to resolve */
	if (inet_pton(AF_INET, target->name, &ip) == 1)
		return ;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(target->name, NULL, &hints, &res) != 0)
		return ;
	len = strlen(buf);
	snprintf(buf + len, size - len, "All addresses of %s :", target->name);
	for (cur = res; cur; cur = cur->ai_next)
	{
		inet_ntop(AF_INET, &((struct sockaddr_in *)cur->ai_addr)->sin_addr, addr, sizeof(addr));
		len = strlen(buf);
		snprintf(buf + len, size - len, " %s", addr);
	}
	len = strlen(buf);
	snprintf(buf + len, size - len, "\n");
	freeaddrinfo(res);
}
