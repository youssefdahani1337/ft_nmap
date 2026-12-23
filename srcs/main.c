#include "../includes/threads.h"
#include <time.h>
#include <sys/time.h>
#include <netdb.h>

#define SCANS_PER_LINE	3
#define RESULTS_WIDTH	56	/* 3 results at their longest fit in it */
#define TABLE_WIDTH		105

static void	print_config(FILE *fd, const t_nmap *cfg)
{
	fprintf(fd, "Scan Configurations\n");
	for (size_t i = 0; i < cfg->nb_targets; i++)
		fprintf(fd, "Target Ip-Address : %s (%s)\n", inet_ntoa(cfg->targets[i].addr), cfg->targets[i].name);
	fprintf(fd, "No of Ports to scan : %d\n", cfg->nb_ports);
	fprintf(fd, "Scans to be performed :");
	for (int i = 0; i < NB_SCAN_TYPES; i++)
		if (cfg->scans & g_scan_order[i])
			fprintf(fd, " %s", scan_name(g_scan_order[i]));
	fprintf(fd, "\nNo of threads : %d\n", cfg->speedup);
	if (cfg->timeout > 0)
		fprintf(fd, "Timeout : %d ms\n", cfg->timeout);
	if (cfg->retries != DEFAULT_RETRIES)
		fprintf(fd, "Retries : %d\n", cfg->retries);
}

static int	now_sec(double *seconds)
{
	struct timespec	ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return (perror("ft_nmap: clock_gettime"), -1);
	*seconds = (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
	return (0);
}

/* Get service name for a port, or "Unassigned" if not found.
** TCP names first; the UDP name is used when UDP is scanned and TCP has none. */
static const char	*get_service_name(uint16_t port, const t_nmap *cfg)
{
	struct servent	*se = NULL;

	if (cfg->scans != SCAN_UDP)
		se = getservbyport(htons(port), "tcp");
	if (!se && (cfg->scans & SCAN_UDP))
		se = getservbyport(htons(port), "udp");
	return (se ? se->s_name : "Unassigned");
}

/* Is `wanted` one of the first `nb` results of this port? */
static int	has_result(const t_port_result *pr, int nb, t_result wanted)
{
	for (int s = 0; s < nb; s++)
		if (pr->res[s] == wanted)
			return (1);
	return (0);
}

/* Open > Closed > Filtered > Open|Filtered > Closed (UDP only) > Unfiltered.
** UDP is the last slot: a closed UDP port says nothing about the TCP port, so it
** must not hide a Filtered TCP result. */
static t_result	get_conclusion(const t_port_result *pr)
{
	if (has_result(pr, NB_SCAN_TYPES, RES_OPEN))
		return (RES_OPEN);
	if (has_result(pr, NB_SCAN_TYPES - 1, RES_CLOSED))
		return (RES_CLOSED);
	if (has_result(pr, NB_SCAN_TYPES, RES_FILTERED))
		return (RES_FILTERED);
	if (has_result(pr, NB_SCAN_TYPES, RES_OPEN_FILTERED))
		return (RES_OPEN_FILTERED);
	if (has_result(pr, NB_SCAN_TYPES, RES_CLOSED))
		return (RES_CLOSED);
	return (RES_UNFILTERED);
}

/* Print one port: at most SCANS_PER_LINE results per line, and the conclusion
** at the end of the last line. */
static void	print_port_row(FILE *fd, const t_nmap *cfg, const t_port_result *pr,
				t_result conclusion)
{
	int	count = 0;
	int	width = 0;

	fprintf(fd, "%-6u %-28s ", pr->port, get_service_name(pr->port, cfg));
	for (int s = 0; s < NB_SCAN_TYPES; s++)
	{
		if (!(cfg->scans & g_scan_order[s]))
			continue ;
		if (count > 0 && count % SCANS_PER_LINE == 0)
		{
			fprintf(fd, "\n%-36s", "");
			width = 0;
		}
		width += fprintf(fd, "%s(%s) ", scan_name(g_scan_order[s]), result_name(pr->res[s]));
		count++;
	}
	fprintf(fd, "%*s%s\n", RESULTS_WIDTH - width, "", result_name(conclusion));
}

/* Print table of ports with the given conclusion status */
static void	print_table(FILE *fd, const t_nmap *cfg, const t_port_result *results,
				t_result table_type)
{
	const char	*title = NULL;
	int			header_printed = 0;

	if (table_type == RES_OPEN)
		title = "Open ports:";
	else
		title = "Closed/Filtered/Unfiltered ports:";

	for (int i = 0; i < cfg->nb_ports; i++)
	{
		t_result	conclusion = get_conclusion(&results[i]);

		if ((table_type == RES_OPEN && conclusion == RES_OPEN)
			|| (table_type != RES_OPEN && conclusion != RES_OPEN))
		{
			if (!header_printed)
			{
				fprintf(fd, "%s\n", title);
				fprintf(fd, "%-6s %-28s %-*s%s\n", "Port", "Service Name (if applicable)",
					RESULTS_WIDTH, "Results", "Conclusion");
				for (int c = 0; c < TABLE_WIDTH; c++)
					fputc('-', fd);
				fputc('\n', fd);
				header_printed = 1;
			}
			print_port_row(fd, cfg, &results[i], conclusion);
		}
	}
	if (header_printed)
		fprintf(fd, "\n");
}

/* Print formatted output tables (Open and Closed/Filtered) */
static void	print_results(FILE *fd, const t_nmap *cfg, struct in_addr target,
				const t_port_result *results)
{
	fprintf(fd, "IP address: %s\n", inet_ntoa(target));
	if (!cfg->open_only)
	{
		print_table(fd, cfg, results, RES_OPEN);
		print_table(fd, cfg, results, RES_CLOSED);
		return ;
	}
	for (int i = 0; i < cfg->nb_ports; i++)
		if (get_conclusion(&results[i]) == RES_OPEN)
			return (print_table(fd, cfg, results, RES_OPEN));
	fprintf(fd, "No open ports found\n\n");
}

/* The report of one target, on the screen or in the --output file. */
static void	print_report(FILE *fd, const t_nmap *cfg, const t_target *target,
				const t_port_result *results, double seconds, const char *dns)
{
	fprintf(fd, "\nScan took %.5f secs\n", seconds);
	fputs(dns, fd);
	print_results(fd, cfg, target->addr, results);
	fflush(fd);
}

/* Scan one target and print its report. `file` is NULL without --output. */
static int	scan_target(const t_nmap *cfg, const t_target *target, t_port_result *results,
				FILE *file)
{
	char	dns[DNS_INFO_LEN] = "";
	double	start;
	double	finish;

	printf("Scanning..\n");
	fflush(stdout);
	if (now_sec(&start) < 0)
		return (-1);
	if (run_scan(cfg, target->addr, results) < 0)
	{
		printf("\n");
		fflush(stdout);
		fprintf(stderr, "ft_nmap: scan of %s failed\n", inet_ntoa(target->addr));
		if (file)
			fprintf(file, "\nScan of %s failed\n", inet_ntoa(target->addr));
		return (-1);
	}
	if (now_sec(&finish) < 0)
		return (-1);
	if (cfg->dns)
		get_dns_info(target, dns, sizeof(dns));
	print_report(stdout, cfg, target, results, finish - start, dns);
	if (file)
		print_report(file, cfg, target, results, finish - start, dns);
	return (0);
}

/* Open the --output file before the scan: a bad path must fail at once, not
** after a long scan. */
static FILE	*open_output(const t_nmap *cfg)
{
	FILE	*file = fopen(cfg->output_arg, "w");

	if (!file)
		fprintf(stderr, "ft_nmap: cannot write '%s': %s\n", cfg->output_arg, strerror(errno));
	else
		print_config(file, cfg);
	return (file);
}

/* A full disk is only seen here: a report that is not complete is an error. */
static int	close_output(const t_nmap *cfg, FILE *file)
{
	int	failed = ferror(file);

	if (fclose(file) != 0)
		failed = 1;
	if (failed)
		fprintf(stderr, "ft_nmap: error writing '%s'\n", cfg->output_arg);
	return (failed ? -1 : 0);
}

/* A target that fails does not stop the next ones, but the final code is an error. */
static int	scan_all(const t_nmap *cfg)
{
	t_port_result	*results;
	FILE			*file = NULL;
	int				sock;
	int				ret = 0;

	/* Check the privileges once, to not repeat the same error for every target */
	sock = open_raw_socket(IPPROTO_TCP);
	if (sock < 0)
		return (-1);
	close(sock);
	results = calloc((size_t)cfg->nb_ports, sizeof(*results));
	if (!results)
		return (perror("ft_nmap: calloc"), -1);
	if (cfg->output_arg && !(file = open_output(cfg)))
		return (free(results), -1);
	for (size_t t = 0; t < cfg->nb_targets; t++)
		if (scan_target(cfg, &cfg->targets[t], results, file) < 0)
			ret = -1;
	if (file && close_output(cfg, file) < 0)
		ret = -1;
	free(results);
	return (ret);
}

int	main(int argc, char **argv)
{
	t_nmap	cfg;
	int		ret = 0;

	srand((unsigned)time(NULL) ^ (unsigned)getpid());
	parse_args(argc, argv, &cfg);
	print_config(stdout, &cfg);
	/* Test hook: tests/test_parse.sh sets it to check parsing without root */
	if (!getenv("FT_NMAP_PARSE_ONLY"))
		ret = scan_all(&cfg);
	free_config(&cfg);
	return (ret < 0 ? EXIT_FAILURE_CODE : 0);
}
