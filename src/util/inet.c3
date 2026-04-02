module util::inet;

import std::net;

fn InetAddress? inet_from_addrinfo(AddrInfo* addrinfo)
{
	char[] raw = ((char*)addrinfo.ai_addr)[:addrinfo.ai_addrlen];
	InetAddress ip = {};

	switch (addrinfo.ai_family)
	{
		case os::AF_INET:
			if (raw.len < 8) return net::GENERAL_ERROR~;
			ip.is_ipv6 = false;
			ip.ipv4.a = raw[4];
			ip.ipv4.b = raw[5];
			ip.ipv4.c = raw[6];
			ip.ipv4.d = raw[7];
			return ip;
		case os::AF_INET6:
			if (raw.len < 24) return net::GENERAL_ERROR~;
			ip.is_ipv6 = true;
			mem::copy(&ip.ipv6arr, &raw[8], 16);
			return ip;
		default:
			return net::GENERAL_ERROR~;
	}
}