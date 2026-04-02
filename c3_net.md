./inetaddr.c3
---
module std::net;
import std::io;

enum IpProtocol : char (AIFamily ai_family)
{
	UNSPECIFIED { os::AF_UNSPEC },
	IPV4        { os::AF_INET   },
	IPV6        { os::AF_INET6  },
}

struct InetAddress (Printable)
{
	bool is_ipv6;
	union
	{
		bitstruct ipv6 : char[16] @bigendian
		{
			ushort a : 0..15;
			ushort b : 16..31;
			ushort c : 32..47;
			ushort d : 48..63;
			ushort e : 64..79;
			ushort f : 80..95;
			ushort g : 96..111;
			ushort h : 112..127;
		}
		bitstruct ip6 : char[16] @bigendian
		{
			uint128 val : 0..127;
		}
		UShortBE[8] ipv6arr;
		bitstruct ipv4 : char[16] @bigendian
		{
			char a : 96..103;
			char b : 104..111;
			char c : 112..119;
			char d : 120..127;
		}
		bitstruct ip4 : char[16] @bigendian
		{
			uint val : 96..127;
		}
	}
}


fn usz? InetAddress.to_format(InetAddress* addr, Formatter* formatter) @dynamic
{
	if (addr.is_ipv6)
	{
		return formatter.printf("%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x",
			addr.ipv6.a, addr.ipv6.b, addr.ipv6.c, addr.ipv6.d,
			addr.ipv6.e, addr.ipv6.f, addr.ipv6.g, addr.ipv6.h)!;
	}
	return formatter.printf("%d.%d.%d.%d", addr.ipv4.a, addr.ipv4.b, addr.ipv4.c, addr.ipv4.d)!;
}

fn String InetAddress.to_string(&self, Allocator allocator)
{
	return string::format(allocator, "%s", *self);
}

fn String InetAddress.to_tstring(&self)
{
	return string::format(tmem, "%s", *self);
}

fn InetAddress? ipv6_from_str(String s)
{
	uint sections = 0;
	if (s.len < 2) return INVALID_IP_STRING~;
	foreach (c : s) if (c == ':') sections++;
	int zero_segment_len = s[0] == ':' || s[^1] == ':' ? 9 - sections : 8 - sections;
	if (zero_segment_len == 7 && s.len == 2) return { .is_ipv6 = true };
	if (zero_segment_len > 7) return INVALID_IP_STRING~;
	usz index = 0;
	bool last_was_colon, found_zero;
	int current = -1;
	InetAddress addr = { .is_ipv6 = true };
	foreach (i, c : s)
	{
		if (c == ':')
		{
			if (!last_was_colon)
			{
				if (current == -1)
				{
					last_was_colon = true;
					continue;
				}
				if (current < 0 || current > 65535) return INVALID_IP_STRING~;
				addr.ipv6arr[index++].val = (ushort)current;
				current = -1;
				last_was_colon = true;
				continue;
			}
			assert(current == -1);
			// Check that this is the first ::
			if (found_zero) return INVALID_IP_STRING~;
			// Also check that the zeroed section is at least 2
			if (zero_segment_len < 2) return INVALID_IP_STRING~;
			// Skip (will be zero by default
			index += zero_segment_len;
			found_zero = true;
			last_was_colon = false;
			continue;
		}
		last_was_colon = false;
		if (index > 7 || !c.is_xdigit()) return INVALID_IP_STRING~;
		if (current < 0) current = 0;
		current = current * 16 + (c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
	}
	// Ends with ::
	if (index == 8 && current == -1) return addr;

	// Ends with number
	if (index != 7 || current < 0 || current > 65535) return INVALID_IP_STRING~;
	addr.ipv6arr[7].val = (ushort)current;
	return addr;
}

fn InetAddress? ipv4_from_str(String s)
{
	InetAddress addr;
	int element;
	int current = -1;
	foreach (c : s)
	{
		if (c == '.')
		{
			if (current < 0) return INVALID_IP_STRING~;
			if (current > 255) return INVALID_IP_STRING~;
			switch (element)
			{
				case 0: addr.ipv4.a = (char)current;
				case 1: addr.ipv4.b = (char)current;
				case 2: addr.ipv4.c = (char)current;
				default: return INVALID_IP_STRING~;
			}
			current = -1;
			element++;
			continue;
		}
		if (element > 3 || c < '0' || c > '9') return INVALID_IP_STRING~;
		if (current < 0)
		{
			current = c - '0';
			continue;
		}
		current = current * 10 + c - '0';
	}
	if (element != 3 || current < 0 || current > 255) return INVALID_IP_STRING~;
	addr.ipv4.d = (char)current;
	return addr;
}

fn bool InetAddress.is_loopback(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ip6.val == 1;
	}
	return addr.ipv4.a == 127;
}

fn bool InetAddress.is_any_local(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ip6.val == 0;
	}
	return addr.ip4.val == 0;
}

fn bool InetAddress.is_link_local(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xfa && (addr.ipv6.b & 0xc0) == 0x80;
	}
	return addr.ipv4.a == 169 && addr.ipv4.b == 254;
}

fn bool InetAddress.is_site_local(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xfe && (addr.ipv6.b & 0xc0) == 0xc0;
	}
	// 10/8 172.16/12 192.168/16
	switch
	{
		case addr.ipv4.a == 10:
		case addr.ipv4.a == 172 && (addr.ipv4.b & 0xF0) == 16:
		case addr.ipv4.a == 192 && addr.ipv4.b == 168:
			return true;
		default:
			return false;
	}
}

fn bool InetAddress.is_multicast(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xff;
	}
	return addr.ip4.val & 0xf0000000 == 0xe0000000;
}

fn bool InetAddress.is_multicast_global(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xff && (addr.ipv6.b & 0x0f) == 0x0e;
	}
	return addr.ipv4.a >= 224 && addr.ipv4.a <= 238
		&& !(addr.ipv4.a == 224 && addr.ipv4.b == 0 && addr.ipv4.c == 0);
}

fn bool InetAddress.is_multicast_node_local(InetAddress* addr)
{
	if (!addr.is_ipv6) return false;
	return addr.ipv6.a == 0xff && addr.ipv6.b & 0x0f == 0x01;
}

fn bool InetAddress.is_multicast_site_local(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xff && addr.ipv6.b & 0x0f == 0x05;
	}
	return addr.ipv4.a == 239 && addr.ipv4.b == 255;
}

fn bool InetAddress.is_multicast_org_local(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xff && addr.ipv6.b & 0x0f == 0x08;
	}
	return addr.ipv4.a == 239 && addr.ipv4.b >= 192 && addr.ipv4.b <= 195;
}

fn bool InetAddress.is_multicast_link_local(InetAddress* addr)
{
	if (addr.is_ipv6)
	{
		return addr.ipv6.a == 0xff && (addr.ipv6.b & 0x0f) == 0x02;
	}
	return addr.ipv4.a == 224 && addr.ipv4.b == 0 && addr.ipv4.c == 0;
}

fn AddrInfo*? addrinfo(String host, uint port, AIFamily ai_family, AISockType ai_socktype) @if(os::SUPPORTS_INET) => @pool()
{
	ZString zhost = host.zstr_tcopy();
	DString str = dstring::temp_with_capacity(32);
	str.appendf("%d", port);
	AddrInfo hints = { .ai_family = ai_family, .ai_socktype = ai_socktype };
	AddrInfo* ai;
	if (os::getaddrinfo(zhost, str.zstr_view(), &hints, &ai)) return ADDRINFO_FAILED~;
	return ai;
}


---
./net.c3
---
module std::net;
import std::io;

faultdef
	INVALID_URL,
	URL_TOO_LONG,
	INVALID_SOCKET,
	GENERAL_ERROR,
	INVALID_IP_STRING,
	ADDRINFO_FAILED,
	CONNECT_FAILED,
	LISTEN_FAILED,
	ACCEPT_FAILED,
	WRITE_FAILED,
	READ_FAILED,
	SOCKOPT_FAILED,

	SOCKETS_NOT_INITIALIZED,
	STILL_PROCESSING_CALLBACK,
	BAD_SOCKET_DESCRIPTOR,
	NOT_A_SOCKET,
	CONNECTION_REFUSED,
	CONNECTION_TIMED_OUT,
	ADDRESS_IN_USE,
	CONNECTION_ALREADY_IN_PROGRESS,
	ALREADY_CONNECTED,
	NETWORK_UNREACHABLE,
	OPERATION_NOT_SUPPORTED_ON_SOCKET,
	CONNECTION_RESET;

fn uint? ipv4toint(String s)
{
	uint out;
	int element;
	int current = -1;
	foreach (c : s)
	{
		if (c == '.')
		{
			if (current < 0) return INVALID_IP_STRING~;
			out = out << 8 + current;
			current = -1;
			element++;
			continue;
		}
		if (element > 3 || c < '0' || c > '9') return INVALID_IP_STRING~;
		if (current < 0)
		{
			current = c - '0';
			continue;
		}
		current = current * 10 + c - '0';
	}
	if (element != 3 || current < 0) return INVALID_IP_STRING~;
	out = out << 8 + current;
	return out;
}

fn String? int_to_ipv4(uint val, Allocator allocator)
{
	char[3 * 4 + 3 + 1] buffer;
	String res = (String)io::bprintf(&buffer, "%d.%d.%d.%d", val >> 24, (val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF)!;
	return res.copy(allocator);
}


---
./socket.c3
---
module std::net @if(os::SUPPORTS_INET);
import std::io, std::os, std::time, libc;

struct Socket (InStream, OutStream)
{
	NativeSocket sock;
	Socklen_t ai_addrlen;
	// TODO proper way to get the size of sockaddr_storage
	// https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/ms740504(v=vs.85)
	char[128] ai_addr_storage;
}

macro void @loop_over_ai(AddrInfo* ai; @body(NativeSocket fd, AddrInfo* ai))
{
	while (ai)
	{
		NativeSocket sockfd = os::socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol);
		if (sockfd.is_valid())
		{
			@body(sockfd, ai);
		}
		ai = ai.ai_next;
	}
}

const Duration POLL_FOREVER = (Duration)-1;

constdef PollSubscribe : ushort
{
	ANY_READ     = os::POLLIN,
	PRIO_READ    = os::POLLPRI,
	OOB_READ     = os::POLLRDBAND,
	READ         = os::POLLRDNORM,
	ANY_WRITE    = os::POLLOUT,
	OOB_WRITE    = os::POLLWRBAND,
	WRITE        = os::POLLWRNORM,
}

const PollSubscribe SUBSCRIBE_ANY_READ     = (PollSubscribe)os::POLLIN;
const PollSubscribe SUBSCRIBE_PRIO_READ    = (PollSubscribe)os::POLLPRI;
const PollSubscribe SUBSCRIBE_OOB_READ     = (PollSubscribe)os::POLLRDBAND;
const PollSubscribe SUBSCRIBE_READ         = (PollSubscribe)os::POLLRDNORM;
const PollSubscribe SUBSCRIBE_ANY_WRITE    = (PollSubscribe)os::POLLOUT;
const PollSubscribe SUBSCRIBE_OOB_WRITE    = (PollSubscribe)os::POLLWRBAND;
const PollSubscribe SUBSCRIBE_WRITE        = (PollSubscribe)os::POLLWRNORM;

constdef PollEvent : ushort
{
	READ_PRIO  = os::POLLPRI,
	READ_OOB   = os::POLLRDBAND,
	READ       = os::POLLRDNORM,
	WRITE_OOB  = os::POLLWRBAND,
	WRITE      = os::POLLWRNORM,
	DISCONNECT = os::POLLHUP,
	ERROR      = os::POLLERR,
	INVALID    = os::POLLNVAL,
}

const PollEvent POLL_EVENT_READ_PRIO  = (PollEvent)os::POLLPRI;
const PollEvent POLL_EVENT_READ_OOB   = (PollEvent)os::POLLRDBAND;
const PollEvent POLL_EVENT_READ       = (PollEvent)os::POLLRDNORM;
const PollEvent POLL_EVENT_WRITE_OOB  = (PollEvent)os::POLLWRBAND;
const PollEvent POLL_EVENT_WRITE      = (PollEvent)os::POLLWRNORM;
const PollEvent POLL_EVENT_DISCONNECT = (PollEvent)os::POLLHUP;
const PollEvent POLL_EVENT_ERROR      = (PollEvent)os::POLLERR;
const PollEvent POLL_EVENT_INVALID    = (PollEvent)os::POLLNVAL;

alias PollSubscribes @deprecated("Use PollSubscribe") = PollSubscribe;
alias PollEvents @deprecated("Use PollEvent") = PollEvent;

struct Poll
{
	NativeSocket socket;
	PollSubscribe events;
	PollEvent revents;
}

<*
 @param [inout] polls
 @param timeout : "duration to poll (clamped to CInt.max ms), or POLL_FOREVER."
*>
fn ulong? poll(Poll[] polls, Duration timeout)
{
	return poll_ms(polls, timeout == POLL_FOREVER ? -1 : timeout.to_ms()) @inline;
}

<*
 @param [inout] polls
 @param timeout_ms : "duration to poll in ms or -1. Clamped to CInt.max"
*>
fn ulong? poll_ms(Poll[] polls, long timeout_ms)
{
	if (timeout_ms > CInt.max) timeout_ms = CInt.max;
	$if env::WIN32:
		CInt result = win32::wsaPoll((Win32_LPWSAPOLLFD)polls.ptr, (Win32_ULONG)polls.len, (CInt)timeout_ms);
	$else
		CInt result = os::poll((Posix_pollfd*)polls.ptr, (Posix_nfds_t)polls.len, (CInt)timeout_ms);
	$endif
	return result < 0 ? os::socket_error()~ : (ulong)result;
}

macro Socket new_socket(fd, ai)
{
	Socket sock = { .sock = fd, .ai_addrlen = ai.ai_addrlen };
	assert(sock.ai_addr_storage.len >= ai.ai_addrlen, "storage %d < addrlen %d", sock.ai_addr_storage.len, ai.ai_addrlen);
	mem::copy(&sock.ai_addr_storage, (void*)ai.ai_addr, ai.ai_addrlen);
	return sock;
}

enum SocketOption : char (CInt value)
{
	REUSEADDR                  { os::SO_REUSEADDR },
	REUSEPORT @if(!env::WIN32) { os::SO_REUSEPORT },
	KEEPALIVE                  { os::SO_KEEPALIVE },
	BROADCAST                  { os::SO_BROADCAST },
	OOBINLINE                  { os::SO_OOBINLINE },
	DONTROUTE                  { os::SO_DONTROUTE },
}

fn bool? Socket.get_broadcast(&self) => self.get_option(BROADCAST);
fn bool? Socket.get_keepalive(&self) => self.get_option(KEEPALIVE);
fn bool? Socket.get_reuseaddr(&self) => self.get_option(REUSEADDR);
fn bool? Socket.get_dontroute(&self) => self.get_option(DONTROUTE);
fn bool? Socket.get_oobinline(&self) => self.get_option(OOBINLINE);

fn void? Socket.set_broadcast(&self, bool value) => self.set_option(BROADCAST, value);
fn void? Socket.set_keepalive(&self, bool value) => self.set_option(KEEPALIVE, value);
fn void? Socket.set_reuseaddr(&self, bool value) => self.set_option(REUSEADDR, value);
fn void? Socket.set_dontroute(&self, bool value) => self.set_option(DONTROUTE, value);
fn void? Socket.set_oobinline(&self, bool value) => self.set_option(OOBINLINE, value);

fn void? Socket.set_option(&self, SocketOption option, bool value)
{
	CInt flag = (CInt)value;
	int errcode = os::setsockopt(self.sock, os::SOL_SOCKET, option.value, &flag, CInt.sizeof);
	if (errcode != 0) return SOCKOPT_FAILED~;
}

fn bool? Socket.get_option(&self, SocketOption option)
{
	CInt flag;
	Socklen_t socklen = CInt.sizeof;
	int errcode = os::getsockopt(self.sock, os::SOL_SOCKET, option.value, &flag, &socklen);
	if (errcode != 0) return SOCKOPT_FAILED~;
	return (bool)flag;
}

fn usz? Socket.read(&self, char[] bytes) @dynamic
{
$if env::WIN32:
	isz n = libc::recv(self.sock, bytes.ptr, (int)bytes.len, 0);
$else
	isz n = libc::recv(self.sock, bytes.ptr, bytes.len, 0);
$endif
	if (n < 0) return os::socket_error()~;
	return (usz)n;
}

fn char? Socket.read_byte(&self) @dynamic => io::read_byte_using_read(self);

fn usz? Socket.write(&self, char[] bytes) @dynamic
{
$if env::WIN32:
	isz n = libc::send(self.sock, bytes.ptr, (int)bytes.len, 0);
$else
	isz n = libc::send(self.sock, bytes.ptr, bytes.len, 0);
$endif
	if (n < 0) return os::socket_error()~;
	return (usz)n;
}

fn void? Socket.write_byte(&self, char byte) @dynamic => io::write_byte_using_write(self, byte);

fn void? Socket.destroy(&self) @dynamic
{
	self.close()!;
}
fn void? Socket.close(&self) @inline @dynamic
{
	self.sock.close()!;
}

fn usz? Socket.peek(&self, char[] bytes) @dynamic
{
  $if env::WIN32:
	  isz n = libc::recv(self.sock, bytes.ptr, (int)bytes.len, os::MSG_PEEK);
  $else
	  isz n = libc::recv(self.sock, bytes.ptr, bytes.len, os::MSG_PEEK);
  $endif
	if (n < 0) return os::socket_error()~;
	return (usz)n;
}

enum SocketShutdownHow : (CInt native_value)
{
	RECEIVE { env::WIN32 ??? libc::SD_RECEIVE : libc::SHUT_RD },
	SEND    { env::WIN32 ??? libc::SD_SEND : libc::SHUT_WR    },
	BOTH    { env::WIN32 ??? libc::SD_BOTH : libc::SHUT_RDWR  },
}

fn void? Socket.shutdown(&self, SocketShutdownHow how)
{
	if (libc::shutdown(self.sock, how.native_value) < 0)
	{
		return os::socket_error()~;
	}
}


---
./socket_private.c3
---
module std::net @if(os::SUPPORTS_INET);
import std::time, libc, std::os;
import std::core::env;
import std::net::os;



macro void? apply_sockoptions(sockfd, options) @private
{
	Socket sock = { .sock = sockfd };
	foreach (o : options) sock.set_option(o, true)!;
}

fn Socket? connect_from_addrinfo(AddrInfo* addrinfo, SocketOption[] options) @private
{
	$if env::WIN32:
		os::start_wsa()!;
	$endif
	@loop_over_ai(addrinfo; NativeSocket sockfd, AddrInfo* ai)
	{
		apply_sockoptions(sockfd, options)!;
		int errcode = os::connect(sockfd, ai.ai_addr, ai.ai_addrlen);
		// Keep the first successful connection.
		if (!errcode) return new_socket(sockfd, ai);
	};
	return os::socket_error()~;
}

fn bool last_error_is_delayed_connect()
{
	$switch:
		$case env::WIN32:
		switch (win32::wsaGetLastError())
		{
			case wsa::EWOULDBLOCK:
			case wsa::EINPROGRESS: return true;
			default: return false;
		}
		$default:
		Errno err = libc::errno();
		return err == EINPROGRESS || err == EAGAIN || err == EWOULDBLOCK;
	$endswitch
}

fn Socket? connect_with_timeout_from_addrinfo(AddrInfo* addrinfo, SocketOption[] options, Duration timeout) @private
{
	$if env::WIN32:
		os::start_wsa()!;
	$endif
	Clock c;
	@loop_over_ai(addrinfo; NativeSocket sockfd, AddrInfo* ai)
	{
		apply_sockoptions(sockfd, options)!;
		sockfd.set_non_blocking(true)!;
		int errcode = os::connect(sockfd, ai.ai_addr, ai.ai_addrlen);
		if (!errcode)
		{
			// It worked, restore blocking.
			sockfd.set_non_blocking(false)!;
			return new_socket(sockfd, ai);
		}
		if (last_error_is_delayed_connect())
		{
			Duration timeout_left = timeout;
			if (c)
			{
				Duration to_remove = c.to_now().to_duration();
				if (to_remove >= timeout_left)
				{
					return CONNECTION_TIMED_OUT~;
				}
				timeout_left -= to_remove;
			}
			else
			{
				c = clock::now();
			}
			Poll poll_request = { sockfd, SUBSCRIBE_ANY_WRITE, (PollEvent)0 };
			if (!poll((&poll_request)[:1], timeout_left)!)
			{
				return CONNECTION_TIMED_OUT~;
			}
			if (poll_request.revents & POLL_EVENT_WRITE)
			{
				sockfd.set_non_blocking(false)!;
				return new_socket(sockfd, ai);
			}
		}
	};
	return os::socket_error()~;
}

fn Socket? connect_async_from_addrinfo(AddrInfo* addrinfo, SocketOption[] options) @private
{
	$if env::WIN32:
		os::start_wsa()!;
	$endif
	@loop_over_ai(addrinfo; NativeSocket sockfd, AddrInfo* ai)
	{
		apply_sockoptions(sockfd, options)!;
		sockfd.set_non_blocking(true)!;
		int errcode = os::connect(sockfd, ai.ai_addr, ai.ai_addrlen);
		if (!errcode || last_error_is_delayed_connect())
		{
			// Keep the first successful connection.
			return new_socket(sockfd, ai);
		}
	};
	return os::socket_error()~;
}

macro void @network_loop_over_ai(network, host, port; @body(fd, ai)) @private
{
	$if env::WIN32:
		os::start_wsa()!;
	$endif
	AddrInfo* ai = network.addrinfo(host, port)!;
	AddrInfo* first = ai;
	defer os::freeaddrinfo(first);
	while (ai)
	{
		NativeSocket sockfd = os::socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol);
		if (sockfd > 0)
		{
			@body(sockfd, ai);
		}
		ai = ai.ai_next;
	}
}


---
./tcp.c3
---
module std::net::tcp @if(os::SUPPORTS_INET);
import std::net @public;
import std::time, libc;
import std::os::win32;
import std::core::env;
import std::net::os;



typedef TcpSocket = inline Socket;
typedef TcpServerSocket = inline Socket;

fn TcpSocket? connect(String host, uint port, Duration timeout = time::DURATION_ZERO, SocketOption... options, IpProtocol ip_protocol = UNSPECIFIED)
{
	AddrInfo* ai =  net::addrinfo(host, port, ip_protocol.ai_family, os::SOCK_STREAM)!;
	defer os::freeaddrinfo(ai);
	if (timeout > time::DURATION_ZERO)
	{
		return (TcpSocket)net::connect_with_timeout_from_addrinfo(ai, options, timeout)!;
	}
	return connect_to(ai, ...options);
}

fn TcpSocket? connect_async(String host, uint port, SocketOption... options, IpProtocol ip_protocol = UNSPECIFIED)
{
	AddrInfo* ai = net::addrinfo(host, port, ip_protocol.ai_family, os::SOCK_STREAM)!;
	defer os::freeaddrinfo(ai);
	return connect_async_to(ai, ...options);
}

fn TcpSocket? connect_to(AddrInfo* ai, SocketOption... options)
{
	return (TcpSocket)net::connect_from_addrinfo(ai, options);
}

fn TcpSocket? connect_async_to(AddrInfo* ai, SocketOption... options)
{
	return (TcpSocket)net::connect_async_from_addrinfo(ai, options);
}

fn TcpServerSocket? listen(String host, uint port, uint backlog, SocketOption... options, IpProtocol ip_protocol = UNSPECIFIED)
{
	AddrInfo* ai = net::addrinfo(host, port, ip_protocol.ai_family, os::SOCK_STREAM)!;
	defer os::freeaddrinfo(ai);
	return listen_to(ai, backlog, ...options);
}

fn TcpSocket? accept(TcpServerSocket* server_socket)
{
	TcpSocket socket;
	socket.ai_addrlen = socket.ai_addr_storage.len;
	$if env::WIN32:
		os::start_wsa()!;
	$endif
	socket.sock = os::accept(server_socket.sock, (SockAddrPtr)&socket.ai_addr_storage, &socket.ai_addrlen);
	if (!socket.sock.is_valid()) return net::ACCEPT_FAILED~;
	return socket;
}

fn TcpServerSocket? listen_to(AddrInfo* ai, uint backlog, SocketOption... options)
{
	$if env::WIN32:
		os::start_wsa()!;
	$endif
	net::@loop_over_ai(ai; NativeSocket sockfd, AddrInfo* ai_candidate)
	{
		net::apply_sockoptions(sockfd, options)!;
		bool err = os::bind(sockfd, ai_candidate.ai_addr, ai_candidate.ai_addrlen) || os::listen(sockfd, backlog);
		if (!err) return (TcpServerSocket)net::new_socket(sockfd, ai_candidate);
	};
	return os::socket_error()~;
}

struct TcpSocketPair
{
	TcpSocket send;
	TcpSocket recv;
}

fn TcpSocketPair*? TcpSocketPair.init(&self)
{
	$if env::WIN32:
		os::start_wsa()!;

		TcpServerSocket listen_sock = tcp::listen("127.0.0.1", 0, 0)!;

		TcpSocket listen_sock_info;
		listen_sock_info.ai_addrlen = listen_sock.ai_addr_storage.len;

		int sock_result = os::getsockname(listen_sock.sock, (SockAddrPtr) &listen_sock_info.ai_addr_storage,  &listen_sock_info.ai_addrlen);
		if (sock_result < 0) return os::socket_error()~;

		char[] listen_port_bytes = listen_sock_info.ai_addr_storage[2:2];
		char msb = listen_port_bytes[0];
		char lsb = listen_port_bytes[1];
		int listen_port = (msb << 8) | lsb;

		defer (void)listen_sock.close();
		TcpSocket tcp_send_sock = tcp::connect_async("127.0.0.1", listen_port)!;
		TcpSocket tcp_recv_sock = tcp::accept(&listen_sock)!;

	$else
		NativeSocket[2] sockets;
		isz sockpair_result = os::socketpair(os::AF_UNIX, os::SOCK_STREAM, 0, &sockets);
		if (sockpair_result < 0) return os::socket_error()~;

		Socket send_sock = { .sock = sockets[0] };
		TcpSocket tcp_send_sock = (TcpSocket) send_sock;

		Socket recv_sock = { .sock = sockets[1] };
		TcpSocket tcp_recv_sock = (TcpSocket) recv_sock;
	$endif

	*self = { .send = tcp_send_sock,  .recv = tcp_recv_sock };
	return self;
}

fn void? TcpSocketPair.destroy(&self)
{
	{
		defer catch (void)self.recv.close();
		self.send.close()!;
	}
	self.recv.close()!;
}


---
./udp.c3
---
module std::net::udp @if(os::SUPPORTS_INET);
import std::net @public;

typedef UdpSocket = inline Socket;

fn UdpSocket? connect(String host, uint port, SocketOption... options, IpProtocol ip_protocol = UNSPECIFIED)
{
	AddrInfo* ai =  net::addrinfo(host, port, ip_protocol.ai_family, os::SOCK_DGRAM)!;
	defer os::freeaddrinfo(ai);
	return connect_to(ai, ...options);
}

fn UdpSocket? connect_to(AddrInfo* ai, SocketOption... options)
{
	return (UdpSocket)net::connect_from_addrinfo(ai, options);
}

fn UdpSocket? connect_async(String host, uint port, SocketOption... options, IpProtocol ip_protocol = UNSPECIFIED)
{
	AddrInfo* ai =  net::addrinfo(host, port, ip_protocol.ai_family, os::SOCK_DGRAM)!;
	defer os::freeaddrinfo(ai);
	return connect_async_to(ai, ...options);
}

fn UdpSocket? connect_async_to(AddrInfo* ai, SocketOption... options)
{
	return (UdpSocket)net::connect_async_from_addrinfo(ai, options);
}


---
./url.c3
---
module std::net::url;

import std::io, std::collections::map, std::collections::list;

faultdef
	EMPTY,
	INVALID_SCHEME,
	INVALID_USER,
	INVALID_PASSWORD,
	INVALID_HOST,
	INVALID_PATH,
	INVALID_FRAGMENT;

<*
 Represents the actual (decoded) Url.

 An Url can be parsed from a String with `new_parse()` or `temp_parse()`. The
 parsed fields are decoded. The only field that is not decoded is `query`.
 To access the decoded query values, use `new_parse_query(query)`.

 `Url.to_string()` will re-assemble the fields into a valid Url string with
 proper percent-encoded values.

 If the Url struct fields are filled in manually, use the actual (un-encoded)
 values. To create a raw query string, initialize an `UrlQueryValues` map, use
 `UrlQueryValues.add()` to add the query parameters and, finally, call
 `UrlQueryValues.to_string()`.
*>
struct Url(Printable)
{
	String scheme;
	String host;
	uint   port;
	String username;
	String password;
	String path;
	String query;
	String fragment;

	Allocator allocator;
}

<*
 Parse a URL string into a Url struct.

 @param [in] url_string
 @require url_string.len > 0 : "the url_string must be len 1 or more"
 @return "the parsed Url"
*>
fn Url? tparse(String url_string) => parse(tmem, url_string);

<*
 Parse a URL string into a Url struct.

 @param [in] url_string
 @require url_string.len > 0 : "the url_string must be len 1 or more"
 @return "the parsed Url"
*>
fn Url? parse(Allocator allocator, String url_string)
{
	url_string = url_string.trim();
	if (!url_string) return EMPTY~;
	Url url = { .allocator = allocator };

	// Parse scheme
	if (try pos = url_string.index_of("://"))
	{
		if (!pos) return INVALID_SCHEME~;
		url.scheme = url_string[:pos].copy(allocator);
		url_string = url_string[url.scheme.len + 3 ..];
	}
	else if (try pos = url_string.index_of(":"))
	{
		// Handle schemes without authority like 'mailto:'
		if (!pos) return INVALID_SCHEME~;
		url.scheme = url_string[:pos].copy(allocator);
		url.path = decode(allocator, url_string[pos + 1 ..], PATH) ?? INVALID_PATH~!;
		return url;
	}

	// Parse host, port
	if (url.scheme != "urn")
	{
		usz authority_end = url_string.index_of_chars("/?#") ?? url_string.len;
		String authority = url_string[:authority_end];

		if (try user_info_end = authority.index_of_char('@'))
		{
			String userinfo = authority[:user_info_end];
			String username @noinit;
			String password;
			@pool()
			{
				String[] userpass = userinfo.tsplit(":", 2);
				username = userpass[0];
				if (!username.len) return INVALID_USER~;
							url.host =

				url.username = decode(allocator, username, HOST) ?? INVALID_USER~!;
				if (userpass.len) url.password = decode(allocator, userpass[1], USERPASS) ?? INVALID_PASSWORD~!;
			};
			authority = authority[userinfo.len + 1 ..];
		}

		// Check for IPv6 address in square brackets
		String host;
		if (authority.starts_with("[") && authority.contains("]"))
		{
			usz ipv6_end = authority.index_of("]")!;
			host = authority[0 .. ipv6_end];  // Includes closing bracket
			if ((ipv6_end + 1) < authority.len && authority[.. ipv6_end] == ":")
			{
				url.port = authority[.. ipv6_end + 1].to_uint()!;
			}
		}
		else
		{
			@pool()
			{
				String[] host_port = authority.tsplit(":", 2);
				if (host_port.len > 1)
				{
					host = host_port[0];
					url.port = host_port[1].to_uint()!;
				}
				else
				{
					host = authority;
				}
			};
		}
		url.host = decode(allocator, host, HOST) ?? INVALID_HOST~!;
		url_string = url_string[authority_end ..];
	}

	// Parse path
	usz? query_index = url_string.index_of_char('?');
	usz? fragment_index = url_string.index_of_char('#');

	if (@ok(query_index) || @ok(fragment_index))
	{
		usz path_end = min(query_index ?? url_string.len, fragment_index ?? url_string.len);
		url.path = decode(allocator, url_string[:path_end], PATH) ?? INVALID_PATH~!;
		url_string = url_string[path_end ..];
	}
	else
	{
		url.path = decode(allocator, url_string, PATH) ?? INVALID_PATH~!;
		url_string = "";
	}

	// Remove the path part from url for further parsing


	// Parse query
	if (url_string.starts_with("?"))
	{
		usz index = url_string.index_of_char('#') ?? url_string.len;
		url.query = url_string[1 .. index - 1].copy(allocator);
		url_string = url_string[index ..];
	}

	// Parse fragment
	if (url_string.starts_with("#"))
	{
		url.fragment = decode(allocator, url_string[1..], FRAGMENT) ?? INVALID_FRAGMENT~!;
	}
	return url;
}

fn usz? Url.to_format(&self, Formatter* f) @dynamic
{
	usz len;
	// Add scheme if it exists
	if (self.scheme != "")
	{
		len += f.print(self.scheme)!;
		len += f.print(":")!;
		if (self.host.len > 0) len += f.print("//")!;
	}

	// Add username and password if they exist
	if (self.username)
	{
		@stack_mem(64; Allocator smem)
		{
			len += f.print(encode(smem, self.username, USERPASS))!;
		};
		if (self.password)
		{
			len += f.print(":")!;
			@stack_mem(64; Allocator smem)
			{
				len += f.print(encode(smem, self.password, USERPASS))!;
			};
		}
		len += f.print("@")!;
	}

	// Add host
	@stack_mem(128; Allocator smem)
	{
		len += f.print(encode(smem, self.host, HOST))!;
	};

	// Add port
	if (self.port) len += f.printf(":%d", self.port)!;

	// Add path
	@stack_mem(256; Allocator smem)
	{
		len += f.print(encode(smem, self.path, PATH))!;
	};

	// Add query if it exists (note that `query` is expected to
	// be already properly encoded).
	if (self.query)
	{
		len += f.print("?")!;
		len += f.print(self.query)!;
	}

	// Add fragment if it exists
	if (self.fragment)
	{
		@stack_mem(256; Allocator smem)
		{
			len += f.print("#")!;
			len += f.print(encode(smem, self.fragment, FRAGMENT))!;
		};
	}
	return len;
}

fn String Url.to_string(&self, Allocator allocator)
{
	return string::format(allocator, "%s", *self);
}


alias UrlQueryValueList = List{String};

struct UrlQueryValues
{
	inline HashMap{String, UrlQueryValueList} map;
	UrlQueryValueList key_order;
}

<*
 Parse the query parameters of the Url into a UrlQueryValues map.

 @param [in] query
 @return "a UrlQueryValues HashMap"
*>
fn UrlQueryValues parse_query_to_temp(String query) => parse_query(tmem, query);

<*
 Parse the query parameters of the Url into a UrlQueryValues map.

 @param [in] query
 @param [inout] allocator
 @return "a UrlQueryValues HashMap"
*>
fn UrlQueryValues parse_query(Allocator allocator, String query)
{
	UrlQueryValues vals;
	vals.map.init(allocator);
	vals.key_order.init(allocator);

	Splitter raw_vals = query.tokenize("&");
	while (try String rv = raw_vals.next())
	{
		@pool()
		{
			String[] parts = rv.tsplit("=", 2);
			String key = tdecode(parts[0], QUERY) ?? parts[0];
			vals.add(key, parts.len == 1 ? key : (tdecode(parts[1], QUERY) ?? parts[1]));
		};
	}
	return vals;
}

<*
 Add copies of the key and value strings to the UrlQueryValues map. These
 copies are freed when the UrlQueryValues map is freed.

 @param [in] self
 @param key
 @param value
 @return "a UrlQueryValues map"
*>
fn UrlQueryValues* UrlQueryValues.add(&self, String key, String value)
{
	String value_copy = value.copy(self.allocator);
	if (try existing = self.get_ref(key))
	{
		existing.push(value_copy);
	}
	else
	{
		UrlQueryValueList new_list;
		new_list.init_with_array(self.allocator, { value_copy });
		(*self)[key] = new_list;
		self.key_order.push(key.copy(self.allocator));
	}
	return self;
}



fn usz? UrlQueryValues.to_format(&self, Formatter* f) @dynamic
{
	usz len;
	usz i;
	foreach (key: self.key_order)
	{
		@stack_mem(128; Allocator mem)
		{
			String encoded_key = encode(mem, key, QUERY);
			UrlQueryValueList? values = self.map.get(key);
			if (catch values) continue;
			foreach (value : values)
			{
				if (i > 0) len += f.print("&")!;
				len += f.print(encoded_key)!;
				len += f.print("=")!;
				@stack_mem(256; Allocator smem)
				{
					len += f.print(encode(smem, value, QUERY))!;
				};
				i++;
			}
		};
	}
	return len;
}


fn void UrlQueryValues.free(&self)
{
	self.map.@each(;String key, UrlQueryValueList values)
	{
		foreach (value: values) value.free(self.allocator);
		values.free();
	};
	self.map.free();

	foreach (&key: self.key_order) key.free(self.allocator);
	self.key_order.free();
}

<*
 Free an Url struct.

 @param [in] self
*>
fn void Url.free(&self)
{
	if (!self.allocator) return;
	self.scheme.free(self.allocator);
	self.host.free(self.allocator);
	self.username.free(self.allocator);
	self.password.free(self.allocator);
	self.path.free(self.allocator);
	self.query.free(self.allocator);
	self.fragment.free(self.allocator);
}


---
./url_encoding.c3
---
<*
 This module section provides encoding and decoding functions for URL
 components according to RFC 3986.
*>
module std::net::url;
import std::encoding::hex;

enum UrlEncodingMode : char (String allowed)
{
	UNRESERVED { "-_.~" },            // section 2.3
	PATH 	   { "$&+,/:;=@" },       // section 3.3
	HOST 	   { "!$&'()*+,;=:[]" },  // section 3.2.2 (also include ':', '[', ']' for ipv6 hosts)
	USERPASS   { ";:&=+$," },         // section 3.2.1
	QUERY 	   { "" },                // section 3.4
	FRAGMENT   { "$&+,/:;=?@!()*" },  // section 4.1
}

faultdef INVALID_HEX;

<*
 Returns true if char c should be encoded according to RFC 3986.

 @param c : "Character to check if it should be encoded."
 @param mode : "Url encoding mode."
*>
fn bool should_encode(char c, UrlEncodingMode mode) @private
{
	// alphanumeric characters are allowed
	if (c.is_alnum()) return false;

	// unreserved characters are allowed
	if (try UrlEncodingMode.UNRESERVED.allowed.index_of_char(c)) return false;

	// some mode-specific characters are allowed
	if (try mode.allowed.index_of_char(c)) return false;

	// everything else must be encoded
	return true;
}

<*
 Calculate the length of the percent-encoded string.
*>
fn usz encode_len(String s, UrlEncodingMode mode) @inline
{
	usz n;
	foreach (c: s)
	{
		if (!should_encode(c, mode)) continue;
		if (c != ' ' || mode != QUERY)
		{
			n++;
		}
	}
	return s.len + 2 * n;
}

<*
 Encode the string s for a given encoding mode.
 Returned string must be freed.

 @param s : "String to encode"
 @param mode : "Url encoding mode"
 @param [inout] allocator
 @return "Percent-encoded String"
*>
fn String encode(Allocator allocator, String s, UrlEncodingMode mode) => @pool()
{
	usz n = encode_len(s, mode);
	DString builder = dstring::temp_with_capacity(n);

	foreach(i, c: s)
	{
		switch
		{
			// encode spaces in queries
			case c == ' ' && mode == QUERY:
				builder.append_char('+');

			// add encoded char
			case should_encode(c, mode):
				builder.append_char('%');
				String hex = hex::tencode(s[i:1]);
				builder.append(hex.to_upper_tcopy());

			// use char, no encoding needed
			default:
				builder.append_char(c);
		}
	}

	return builder.copy_str(allocator);
}


<*
 Encode string s for a given encoding mode, stored on the temp allocator.

 @param s : "String to encode"
 @param mode : "Url encoding mode"
 @return "Percent-encoded String"
*>
fn String tencode(String s, UrlEncodingMode mode) => encode(tmem, s, mode);

<*
 Calculate the length of the percent-decoded string.

 @return? INVALID_HEX
*>
fn usz? decode_len(String s, UrlEncodingMode mode) @inline
{
	usz n;
	foreach (i, c: s)
	{
		if (c != '%') continue;
		if (i + 2 >= s.len || !s[i+1].is_xdigit() || !s[i+2].is_xdigit())
		{
			return INVALID_HEX~;
		}
		n++;
	}
	return s.len - 2 * n;
}

<*
 Decode string s for a given encoding mode.
 Returned string must be freed.

 @param s : "String to decode"
 @param mode : "Url encoding mode"
 @param [inout] allocator
 @return "Percent-decoded String"
*>
fn String? decode(Allocator allocator, String s, UrlEncodingMode  mode) => @pool()
{
	usz n = decode_len(s, mode)!;
	DString builder = dstring::temp_with_capacity(n);

	for (usz i = 0; i < s.len; i++)
	{
		switch (s[i])
		{
			// decode encoded char
			case '%':
				char[] hex = hex::tdecode(s[i+1:2])!;
				builder.append(hex);
				i += 2;

			// decode space when in queries
			case '+':
				builder.append_char((mode == QUERY) ? ' ' : '+');

			// use char, no decoding needed
			default:
				builder.append_char(s[i]);
		}
	}

	return builder.copy_str(allocator);
}


<*
 Decode string s for a given encoding mode, stored on the temp allocator.

 @param s : "String to decode"
 @param mode : "Url encoding mode"
 @return "Percent-decoded String"
*>
fn String? tdecode(String s, UrlEncodingMode  mode) => decode(tmem, s, mode);


---
./os/android.c3
---
module std::net::os @if(env::ANDROID);
import libc;

const AIFamily PLATFORM_AF_AX25         = 3;
const AIFamily PLATFORM_AF_IPX          = 4;
const AIFamily PLATFORM_AF_APPLETALK    = 5;
const AIFamily PLATFORM_AF_NETROM       = 6;
const AIFamily PLATFORM_AF_BRIDGE       = 7;
const AIFamily PLATFORM_AF_AAL5         = 8;
const AIFamily PLATFORM_AF_X25          = 9;
const AIFamily PLATFORM_AF_INET6        = 10;

const PLATFORM_O_NONBLOCK = 0o4000;

// https://github.com/torvalds/linux/blob/master/include/uapi/asm-generic/socket.h
const int SOL_SOCKET = 1;

const int SO_DEBUG                   = 1; // turn on debugging info recording
const int SO_REUSEADDR               = 2; // allow local address reuse
const int SO_TYPE                    = 3;
const int SO_ERROR                   = 4;
const int SO_DONTROUTE               = 5; // just use interface addresses
const int SO_BROADCAST               = 6; // permit sending of broadcast msgs
const int SO_SNDBUF                  = 7; // Send buffer size
const int SO_RCVBUF                  = 8; // Receive buffer size
const int SO_KEEPALIVE               = 9; // keep connections alive
const int SO_OOBINLINE	             = 10; // leave received OOB data in line
const int SO_NO_CHECK                = 11;
const int SO_PRIORITY                = 12;
const int SO_LINGER	                 = 13; // linger on close if data present (in ticks)
const int SO_BSDCOMPAT               = 14;
const int SO_REUSEPORT               = 15; // allow local address & port reuse
const int SO_RCVLOWAT                = 18;
const int SO_SNDLOWAT                = 19;
const int SO_RCVTIMEO                = 20; // IMPORTANT Verify before use
const int SO_SNDTIMEO                = 21; // IMPORTANT Verify before use
const int SO_BINDTODEVICE            = 25;
const int SO_ATTACH_FILTER           = 26;
const int SO_DETACH_FILTER           = 27;
const int SO_PEERNAME                = 28;
const int SO_TIMESTAMP	             = 29; // IMPORTANT Verify before use timestamp received dgram traffic
const int SO_ACCEPTCONN              = 30;
const int SO_PEERSEC                 = 31;
const int SO_SNDBUFFORCE             = 32;
const int SO_RCVBUFFORCE             = 33;
const int SO_PASSSEC                 = 34;
const int SO_MARK                    = 36;
const int SO_PROTOCOL                = 38;
const int SO_DOMAIN                  = 39;
const int SO_RXQ_OVFL                = 40;
const int SO_WIFI_STATUS             = 41;
const int SO_PEEK_OFF                = 42;
const int SO_NOFCS                   = 43;
const int SO_LOCK_FILTER             = 44;
const int SO_SELECT_ERR_QUEUE        = 45;
const int SO_BUSY_POLL               = 46;
const int SO_MAX_PACING_RATE         = 47;
const int SO_BPF_EXTENSIONS          = 48;
const int SO_INCOMING_CPU            = 49;
const int SO_ATTACH_BPF              = 50;
const int SO_ATTACH_REUSEPORT_CBPF   = 51;
const int SO_ATTACH_REUSEPORT_EBPF   = 52;
const int SO_CNX_ADVICE              = 53;
const int SO_MEMINFO                 = 55;
const int SO_INCOMING_NAPI_ID        = 56;
const int SO_COOKIE                  = 57;
const int SO_PEERGROUPS              = 59;
const int SO_ZEROCOPY                = 60;
const int SO_TXTIME                  = 61;
const int SO_BINDTOIFINDEX           = 62;
const int SO_DETACH_REUSEPORT_BPF    = 68;
const int SO_PREFER_BUSY_POLL        = 69;
const int SO_BUSY_POLL_BUDGET        = 70;
const int SO_NETNS_COOKIE            = 71;
const int SO_BUF_LOCK                = 72;
const int SO_RESERVE_MEM             = 73;
const int SO_TXREHASH                = 74;
const int SO_RCVMARK                 = 75;
const int SO_PASSPIDFD               = 76;
const int SO_PEERPIDFD               = 77;

const CUShort POLLRDNORM              = 0x0040;
const CUShort POLLRDBAND              = 0x0080;
const CUShort POLLWRNORM              = 0x0100;
const CUShort POLLWRBAND              = 0x0200;
const CUShort POLLMSG                 = 0x0400;
const CUShort POLLREMOVE              = 0x1000;
const CUShort POLLRDHUP               = 0x2000;
const CUShort POLLFREE                = 0x4000;
const CUShort POLL_BUSY_LOOP          = 0x8000;

const CInt MSG_PEEK = 0x0002;


---
./os/common.c3
---
module std::net::os;
const bool SUPPORTS_INET = env::LIBC && (env::WIN32 || env::DARWIN || env::LINUX || env::ANDROID || env::OPENBSD || env::NETBSD || env::FREEBSD);

typedef AIFamily = CInt;
typedef AIProtocol = CInt;
typedef AISockType = CInt;
typedef AIFlags = CInt;

alias Socklen_t @if(!env::WIN32) = CUInt;
alias Socklen_t @if(env::WIN32)  = usz;

typedef SockAddrPtr = void*;

struct AddrInfo
{
	AIFlags ai_flags;
	AIFamily ai_family;
	AISockType ai_socktype;
	AIProtocol ai_protocol;
	Socklen_t ai_addrlen;
	struct @if(env::WIN32 || env::DARWIN || env::ANDROID || env::NETBSD)
	{
		ZString ai_canonname;
		SockAddrPtr ai_addr;
	}
	struct @if(env::LINUX || env::OPENBSD || env::FREEBSD)
	{
		SockAddrPtr ai_addr;
		ZString ai_canonname;
	}
	AddrInfo* ai_next;
}


const PLATFORM_O_NONBLOCK @if(!$defined(PLATFORM_O_NONBLOCK)) = 0;

const AISockType SOCK_STREAM                    = (AISockType)1; // Stream
const AISockType SOCK_DGRAM                     = (AISockType)2; // Datagram
const AISockType SOCK_RAW                       = (AISockType)3; // Raw
const AISockType SOCK_RDM                       = (AISockType)4; // Reliably delivered
const AISockType SOCK_SEQPACKET                 = (AISockType)5; // Sequential packet

const AIFlags AI_PASSIVE                        = (AIFlags)0x1;
const AIFlags AI_CANONNAME                      = (AIFlags)0x2;
const AIFlags AI_NUMERICHOST                    = (AIFlags)0x4;

const AIFamily AF_UNSPEC                        = (AIFamily)0;
const AIFamily AF_UNIX                          = (AIFamily)1;
const AIFamily AF_INET                          = (AIFamily)2;
const AIFamily AF_INET6                         = (AIFamily)PLATFORM_AF_INET6;
const AIFamily AF_IPX                           = (AIFamily)PLATFORM_AF_IPX;
const AIFamily AF_APPLETALK                     = (AIFamily)PLATFORM_AF_APPLETALK;

const O_NONBLOCK = PLATFORM_O_NONBLOCK;


<*
 The getaddrinfo() function is used to get a list of IP addresses and port numbers for host hostname and service servname.

 @param [in] nodename
 @param [in] servname
 @param [in] hints
 @param [out] res
 @require (void*)nodename || (void*)servname : "One the names must be non-null"
*>
extern fn CInt getaddrinfo(ZString nodename, ZString servname, AddrInfo* hints, AddrInfo** res) @if(SUPPORTS_INET);

<*
 freeaddrinfo() frees an AddrInfo created by getaddrinfo.

 @param [&in] res
*>
extern fn void freeaddrinfo(AddrInfo* res) @if(SUPPORTS_INET);

<*
 Set options on a socket.

 @param [out] optval
*>
extern fn CInt setsockopt(NativeSocket socket, CInt level, CInt optname, void* optval, Socklen_t optlen) @if(SUPPORTS_INET);

<*
 Get options on a socket

 @param [in] optval
 @param [inout] optlen
*>
extern fn CInt getsockopt(NativeSocket socket, CInt level, CInt optname, void* optval, Socklen_t* optlen) @if(SUPPORTS_INET);

module std::net::os @if(!env::LIBC || !(env::WIN32 || env::DARWIN || env::LINUX || env::ANDROID || env::OPENBSD || env::NETBSD || env::FREEBSD));

const AIFamily PLATFORM_AF_INET6        = 0;
const AIFamily PLATFORM_AF_IPX          = 0;
const AIFamily PLATFORM_AF_APPLETALK    = 0;

const IPPPOTO_IP = 0;
const IPPROTO_ICMP = 1;
const IPPROTO_IGMP = 2;
const IPPROTO_IPV4 = 4;
const IPPROTO_TCP = 6;
const IPPROTO_ST = 7;
const IPPROTO_EGP = 8;
const IPPROTO_PIGP = 9;
const IPPROTO_RCCMON = 10;
const IPPROTO_NVPII = 11;
const IPPROTO_PUP = 12;
const IPPROTO_ARGUS = 13;
const IPPROTO_EMCON = 14;
const IPPROTO_XNET = 15;
const IPPROTO_CHAOS = 16;
const IPPROTO_UDP = 17;
const IPPROTO_MUX = 18;
const IPPROTO_MEAS = 19;
const IPPROTO_HMP = 20;
const IPPROTO_PRM = 21;
const IPPROTO_IDP = 22;
const IPPROTO_TRUNK1 = 23;
const IPPROTO_TRUNK2 = 24;
const IPPROTO_LEAF1 = 25;
const IPPROTO_LEAF2 = 26;
const IPPROTO_RDP = 27;
const IPPROTO_IRTP = 28;
const IPPROTO_TP = 29;
const IPPROTO_BLT = 30;
const IPPROTO_NSP = 31;
const IPPROTO_INP = 32;
const IPPROTO_SEP = 33;
const IPPROTO_3PC = 34;
const IPPROTO_IDPR = 35;
const IPPROTO_XTP = 36;
const IPPROTO_DDP = 37;
const IPPROTO_CMTP = 38;
const IPPROTO_TPXX = 39;
const IPPROTO_IL = 40;
const IPPROTO_IPV6 = 41;
const IPPROTO_SDRP = 42;
const IPPROTO_ROUTING = 43;
const IPPROTO_FRAGMENT = 44;
const IPPROTO_IDRP = 45;
const IPPROTO_RSVP = 46;
const IPPROTO_GRE = 47;
const IPPROTO_MHRP = 48;
const IPPROTO_BHA = 49;
const IPPROTO_ESP = 50;
const IPPROTO_AH = 51;
const IPPROTO_INLSP = 52;
const IPPROTO_SWIPE = 53;
const IPPROTO_NHRP = 54;
const IPPROTO_ICMPV6 = 58;
const IPPROTO_NONE = 59;
const IPPROTO_DSTOPTS = 60;
const IPPROTO_AHIP = 61;
const IPPROTO_CFTP = 62;
const IPPROTO_HELLO = 63;
const IPPROTO_SATEXPAK = 64;
const IPPROTO_KRYPTOLAN = 65;
const IPPROTO_RVD = 66;
const IPPROTO_IPPC = 67;
const IPPROTO_ADFS = 68;
const IPPROTO_SATMON = 69;
const IPPROTO_VISA = 70;
const IPPROTO_IPCV = 71;
const IPPROTO_CPNX = 72;
const IPPROTO_CPHB = 73;
const IPPROTO_WSN = 74;
const IPPROTO_PVP = 75;
const IPPROTO_BRSATMON = 76;
const IPPROTO_ND = 77;
const IPPROTO_WBMON = 78;
const IPPROTO_WBEXPAK = 79;
const IPPROTO_EON = 80;
const IPPROTO_VMTP = 81;
const IPPROTO_SVMTP = 82;
const IPPROTO_VINES = 83;
const IPPROTO_TTP = 84;
const IPPROTO_IGP = 85;
const IPPROTO_DGP = 86;
const IPPROTO_TCF = 87;
const IPPROTO_IGRP = 88;
const IPPROTO_OSPFIGP = 89;
const IPPROTO_SRPC = 90;
const IPPROTO_LARP = 91;
const IPPROTO_MTP = 92;
const IPPROTO_AX25 = 93;
const IPPROTO_IPEIP = 94;
const IPPROTO_MICP = 95;
const IPPROTO_SCCSP = 96;
const IPPROTO_ETHERIP = 97;
const IPPROTO_ENCAP = 98;
const IPPROTO_APES = 99;
const IPPROTO_GMTP = 100;
const IPPROTO_PIM = 103;
const IPPROTO_IPCOMP = 108;
const IPPROTO_PGM = 113;
const IPPROTO_SCTP = 132;
const IPPROTO_DIVERT = 254;
const IPPROTO_RAW = 255;


---
./os/darwin.c3
---
module std::net::os @if(env::DARWIN);
import libc;

const AIFlags AI_NUMERICSERV   = (AIFlags)0x1000;
const AIFlags AI_ALL           = (AIFlags)0x100;
const AIFlags AI_V4MAPPED_CFG  = (AIFlags)0x200;
const AIFlags AI_ADDRCONFIG    = (AIFlags)0x400;
const AIFlags AI_V4MAPPED      = (AIFlags)0x800;
const AIFlags AI_UNUSABLE      = (AIFlags)0x10000000;
const AIFlags AI_DEFAULT       = AI_V4MAPPED_CFG | AI_ADDRCONFIG;

const AIFamily PLATFORM_AF_IMPLINK         = (AIFamily)3;
const AIFamily PLATFORM_AF_PUP             = (AIFamily)4;
const AIFamily PLATFORM_AF_CHAOS           = (AIFamily)5;
const AIFamily PLATFORM_AF_NS              = (AIFamily)6;
const AIFamily PLATFORM_AF_ISO             = (AIFamily)7;
const AIFamily PLATFORM_AF_ECMA            = (AIFamily)8;
const AIFamily PLATFORM_AF_DATAKIT         = (AIFamily)9;
const AIFamily PLATFORM_AF_CCITT           = (AIFamily)10;
const AIFamily PLATFORM_AF_SNA             = (AIFamily)11;
const AIFamily PLATFORM_AF_DECNET          = (AIFamily)12;
const AIFamily PLATFORM_AF_DLI             = (AIFamily)13;
const AIFamily PLATFORM_AF_LAT             = (AIFamily)14;
const AIFamily PLATFORM_AF_HYLINK          = (AIFamily)15;
const AIFamily PLATFORM_AF_APPLETALK       = (AIFamily)16;
const AIFamily PLATFORM_AF_ROUTE           = (AIFamily)17;
const AIFamily PLATFORM_AF_LINK            = (AIFamily)18;
const AIFamily PLATFORM_PSEUDO_AF_XTP      = (AIFamily)19;
const AIFamily PLATFORM_AF_COIP            = (AIFamily)20;
const AIFamily PLATFORM_AF_CNT             = (AIFamily)21;
const AIFamily PLATFORM_PSEUDO_AF_RTIP     = (AIFamily)22;
const AIFamily PLATFORM_AF_IPX             = (AIFamily)23;
const AIFamily PLATFORM_AF_SIP             = (AIFamily)24;
const AIFamily PLATFORM_PSEUDO_AF_PIP      = (AIFamily)25;
const AIFamily PLATFORM_AF_NDRV            = (AIFamily)27;
const AIFamily PLATFORM_AF_ISDN            = (AIFamily)28;
const AIFamily PLATFORM_PSEUDO_AF_KEY      = (AIFamily)29;
const AIFamily PLATFORM_AF_INET6           = (AIFamily)30;
const AIFamily PLATFORM_AF_NATM            = (AIFamily)31;
const AIFamily PLATFORM_AF_SYSTEM          = (AIFamily)32;
const AIFamily PLATFORM_AF_NETBIOS         = (AIFamily)33;
const AIFamily PLATFORM_AF_PPP             = (AIFamily)34;
const AIFamily PLATFORM_PSEUDO_AF_HDRCMPLT = (AIFamily)35;
const AIFamily PLATFORM_AF_IEEE80211       = (AIFamily)37;
const AIFamily PLATFORM_AF_UTUN            = (AIFamily)38;
const AIFamily PLATFORM_AF_VSOCK           = (AIFamily)40;
const AIFamily PLATFORM_AF_MAX             = (AIFamily)41;

const int PLATFORM_O_NONBLOCK = 0x04;

// https://opensource.apple.com/source/xnu/xnu-4570.41.2/bsd/sys/socket.h.auto.html
const int SOL_SOCKET             = 0xffff;
const int SO_DEBUG               = 0x0001; // turn on debugging info recording
const int SO_ACCEPTCONN          = 0x0002; // socket has had listen()
const int SO_REUSEADDR           = 0x0004; // allow local address reuse
const int SO_KEEPALIVE           = 0x0008; // keep connections alive
const int SO_DONTROUTE           = 0x0010; // just use interface addresses
const int SO_BROADCAST           = 0x0020; // permit sending of broadcast msgs
const int SO_USELOOPBACK         = 0x0040; // bypass hardware when possible
const int SO_LINGER	             = 0x0080; // linger on close if data present (in ticks)
const int SO_OOBINLINE	         = 0x0100; // leave received OOB data in line
const int SO_REUSEPORT           = 0x0200; // allow local address & port reuse
const int SO_TIMESTAMP	         = 0x0400; // timestamp received dgram traffic
const int SO_TIMESTAMP_MONOTONIC = 0x0800; // Monotonically increasing timestamp on rcvd dgram
const int SO_DONTTRUNC           = 0x2000; // Apple Retain unread data
const int SO_WANTMORE            = 0x4000; // Apple: Give hint when more data ready
const int SO_WANTOOBFLAG         = 0x8000; // Apple: Want OOB in MSG_FLAG on receive

const int SO_SNDBUF              = 0x1001; // Send buffer size
const int SO_RCVBUF              = 0x1002; // Receive buffer size
const int SO_SNDLOWAT            = 0x1003; // Send low-water mark
const int SO_RCVLOWAT            = 0x1004; // Receive low-water mark
const int SO_SNDTIMEO            = 0x1005; // Send timeout
const int SO_RCVTIMEO            = 0x1006; // Receive timeout
const int SO_ERROR               = 0x1007; // Get error status and clear
const int SO_TYPE                = 0x1008; // Socket type
const int SO_LABEL               = 0x1010; // Socket MAC label
const int SO_PEERLABEL           = 0x1011; // Socket peer MAC label
const int SO_NREAD               = 0x1020; // Apple: get 1st-packet byte count
const int SO_NKE                 = 0x1021; // Apple: Install socket-level NKE
const int SO_NOSIGPIPE           = 0x1022; // Apple: No SIGPIPE on EPIPE
const int SO_NOADDRERR           = 0x1023; // Apple: Returns EADDRNOTAVAIL when src is not available anymore
const int SO_NWRITE              = 0x1024; // Apple: Get number of bytes currently in send socket buffer
const int SO_REUSESHAREUID       = 0x1025; // Apple: Allow reuse of port/socket by different userids
const int SO_LINGER_SEC          = 0x1080; // linger on close if data present (in seconds)


const CShort POLLRDNORM          = 0x0040;
const CShort POLLRDBAND          = 0x0080;
const CShort POLLWRNORM          = POLLOUT;
const CShort POLLWRBAND          = 0x0100;
const CShort POLLEXTEND          = 0x0200; // file may have been extended
const CShort POLLATTRIB          = 0x0400; // file attributes may have changed
const CShort POLLNLINK           = 0x0800; // (un)link/rename may have happened
const CShort POLLWRITE           = 0x1000; // file's contents may have changed

const CInt MSG_PEEK = 0x0002;


---
./os/freebsd.c3
---
module std::net::os @if(env::FREEBSD);
import libc;

// all of this, see FreeBSD /usr/include/sys/socket.h


// Creation flags, OR'ed into socket() and socketpair() type argument.
const SOCK_CLOEXEC		= 0x10000000;
const SOCK_NONBLOCK		= 0x20000000;
const SOCK_CLOFORK		= 0x40000000;


//  Option flags per-socket.

const int SO_DEBUG			= 0x00000001;	// turn on debugging info recording 
const int SO_ACCEPTCONN		= 0x00000002;	// socket has had listen() 
const int SO_REUSEADDR		= 0x00000004;	// allow local address reuse 
const int SO_KEEPALIVE		= 0x00000008;	// keep connections alive 
const int SO_DONTROUTE		= 0x00000010;	// just use interface addresses 
const int SO_BROADCAST		= 0x00000020;	// permit sending of broadcast msgs 
const int SO_USELOOPBACK	= 0x00000040;	// bypass hardware when possible 
const int SO_LINGER			= 0x00000080;	// linger on close if data present 
const int SO_OOBINLINE		= 0x00000100;	// leave received OOB data in line 
const int SO_REUSEPORT		= 0x00000200;	// allow local address & port reuse 
const int SO_TIMESTAMP		= 0x00000400;	// timestamp received dgram traffic 
const int SO_NOSIGPIPE		= 0x00000800;	// no SIGPIPE from EPIPE 
const int SO_ACCEPTFILTER	= 0x00001000;	// there is an accept filter 
const int SO_BINTIME		= 0x00002000;	// timestamp received dgram traffic 
const int SO_NO_OFFLOAD		= 0x00004000;	// socket cannot be offloaded 
const int SO_NO_DDP			= 0x00008000;	// disable direct data placement 
const int SO_REUSEPORT_LB	= 0x00010000;	// reuse with load balancing 
const int SO_RERROR			= 0x00020000;	// keep track of receive errors 



// Additional options, not kept in so_options.

const int SO_SNDBUF				= 0x1001;		// send buffer size 
const int SO_RCVBUF				= 0x1002;		// receive buffer size 
const int SO_SNDLOWAT			= 0x1003;		// send low-water mark 
const int SO_RCVLOWAT			= 0x1004;		// receive low-water mark 
const int SO_SNDTIMEO			= 0x1005;		// send timeout 
const int SO_RCVTIMEO			= 0x1006;		// receive timeout 
const int SO_ERROR				= 0x1007;		// get error status and clear 
const int SO_TYPE				= 0x1008;		// get socket type 
const int SO_LABEL				= 0x1009;		// socket's MAC label 
const int SO_PEERLABEL			= 0x1010;		// socket's peer's MAC label
const int SO_LISTENQLIMIT		= 0x1011;		// socket's backlog limit 
const int SO_LISTENQLEN			= 0x1012;		// socket's complete queue lenth
const int SO_LISTENINCQLEN		= 0x1013;		// socket's incomplete queue lenth
const int SO_FIB				= 0x1014;		// get or set socket FIB 
const int SO_SETFIB				= SO_FIB;		// backward compat alias 
const int SO_USER_COOKIE		= 0x1015;		// user cookie (dummynet etc.)
const int SO_PROTOCOL			= 0x1016;		// get socket protocol (Linux name)
const int SO_PROTOTYPE			= SO_PROTOCOL;	// alias for SO_PROTOCOL (SunOS name)
const int SO_TS_CLOCK			= 0x1017;		// clock type used for SO_TIMESTAMP
const int SO_MAX_PACING_RATE	= 0x1018;		// socket's max TX pacing rate (Linux name)
const int SO_DOMAIN				= 0x1019;		// get socket domain 
const int SO_SPLICE				= 0x1023;		// splice data to other socket 

const SO_TS_REALTIME_MICRO		= 0;	// microsecond resolution, realtime 
const SO_TS_BINTIME				= 1;	// sub-nanosecond resolution, realtime 
const SO_TS_REALTIME			= 2;	// nanosecond resolution, realtime 
const SO_TS_MONOTONIC			= 3;	// nanosecond resolution, monotonic 
const SO_TS_DEFAULT				= SO_TS_REALTIME_MICRO;
const SO_TS_CLOCK_MAX			= SO_TS_MONOTONIC;

const int SOL_SOCKET			= 0xFFFF;	// options for socket level


// Address families.

const AIFamily PLATFORM_AF_UNSPEC			= 0;		// unspecified 
const AIFamily PLATFORM_AF_UNIX				= 1;		// standardized name for AF_LOCAL 
const AIFamily PLATFORM_AF_LOCAL			= PLATFORM_AF_UNIX;	// local to host (pipes, portals) 
const AIFamily PLATFORM_AF_INET				= 2;		// internetwork: UDP, TCP, etc. 
const AIFamily PLATFORM_AF_IMPLINK			= 3;		// arpanet imp addresses 
const AIFamily PLATFORM_AF_PUP				= 4;		// pup protocols: e.g. BSP 
const AIFamily PLATFORM_AF_CHAOS			= 5;		// mit CHAOS protocols 
const AIFamily PLATFORM_AF_NETBIOS			= 6;		// SMB protocols 
const AIFamily PLATFORM_AF_ISO				= 7;		// ISO protocols 
const AIFamily PLATFORM_AF_OSI				= PLATFORM_AF_ISO;
const AIFamily PLATFORM_AF_ECMA				= 8;		// European computer manufacturers 
const AIFamily PLATFORM_AF_DATAKIT			= 9;		// datakit protocols 
const AIFamily PLATFORM_AF_CCITT			= 10;		// CCITT protocols, X.25 etc 
const AIFamily PLATFORM_AF_SNA				= 11;		// IBM SNA 
const AIFamily PLATFORM_AF_DECNET			= 12;		// DECnet 
const AIFamily PLATFORM_AF_DLI				= 13;		// DEC Direct data link interface 
const AIFamily PLATFORM_AF_LAT				= 14;		// LAT 
const AIFamily PLATFORM_AF_HYLINK			= 15;		// NSC Hyperchannel 
const AIFamily PLATFORM_AF_APPLETALK		= 16;		// Apple Talk 
const AIFamily PLATFORM_AF_ROUTE			= 17;		// Internal Routing Protocol 
const AIFamily PLATFORM_AF_LINK				= 18;		// Link layer interface 
const AIFamily PLATFORM_PSEUDO_AF_XTP		= 19;		// eXpress Transfer Protocol (no AF) 
const AIFamily PLATFORM_AF_COIP				= 20;		// connection-oriented IP, aka ST II 
const AIFamily PLATFORM_AF_CNT				= 21;		// Computer Network Technology 
const AIFamily PLATFORM_PSEUDO_AF_RTIP		= 22;		// Help Identify RTIP packets 
const AIFamily PLATFORM_AF_IPX				= 23;		// Novell Internet Protocol 
const AIFamily PLATFORM_AF_SIP				= 24;		// Simple Internet Protocol 
const AIFamily PLATFORM_PSEUDO_AF_PIP		= 25;		// Help Identify PIP packets 
const AIFamily PLATFORM_AF_ISDN				= 26;		// Integrated Services Digital Network
const AIFamily PLATFORM_AF_E164				= PLATFORM_AF_ISDN;	// CCITT E.164 recommendation 
const AIFamily PLATFORM_PSEUDO_AF_KEY		= 27;		// Internal key-management function 
const AIFamily PLATFORM_AF_INET6			= 28;		// IPv6 
const AIFamily PLATFORM_AF_NATM				= 29;		// native ATM access 
const AIFamily PLATFORM_AF_ATM				= 30;		// ATM 
const AIFamily PLATFORM_PSEUDO_AF_HDRCMPLT  = 31;		// Used by BPF to not rewrite headers in interface output routine 
const AIFamily PLATFORM_AF_NETGRAPH			= 32;		// Netgraph sockets 
const AIFamily PLATFORM_AF_SLOW				= 33;		// 802.3ad slow protocol 
const AIFamily PLATFORM_AF_SCLUSTER			= 34;		// Sitara cluster protocol 
const AIFamily PLATFORM_AF_ARP				= 35;
const AIFamily PLATFORM_AF_BLUETOOTH		= 36;		// Bluetooth sockets 
const AIFamily PLATFORM_AF_IEEE80211		= 37;		// IEEE 802.11 protocol 
const AIFamily PLATFORM_AF_NETLINK			= 38;		// Netlink protocol 
const AIFamily PLATFORM_AF_INET_SDP			= 40;		// OFED Socket Direct Protocol ipv4 
const AIFamily PLATFORM_AF_INET6_SDP		= 42;		// OFED Socket Direct Protocol ipv6 
const AIFamily PLATFORM_AF_HYPERV			= 43;		// HyperV sockets 
const AIFamily PLATFORM_AF_DIVERT			= 44;		// divert(4) 
const AIFamily PLATFORM_AF_IPFWLOG			= 46;
const AIFamily PLATFORM_AF_MAX				= 46;

const int SOCK_MAXADDRLEN = 255;	// longest possible addresses


//Protocol families, same as address families for now.

const PF_UNSPEC		= PLATFORM_AF_UNSPEC;
const PF_LOCAL		= PLATFORM_AF_LOCAL;
const PF_UNIX		= PLATFORM_AF_LOCAL;	// backward compatibility 
const PF_INET		= PLATFORM_AF_INET;
const PF_IMPLINK	= PLATFORM_AF_IMPLINK;
const PF_PUP		= PLATFORM_AF_PUP;
const PF_CHAOS		= PLATFORM_AF_CHAOS;
const PF_NETBIOS	= PLATFORM_AF_NETBIOS;
const PF_ISO		= PLATFORM_AF_ISO;
const PF_OSI		= PLATFORM_AF_ISO;
const PF_ECMA		= PLATFORM_AF_ECMA;
const PF_DATAKIT	= PLATFORM_AF_DATAKIT;
const PF_CCITT		= PLATFORM_AF_CCITT;
const PF_SNA		= PLATFORM_AF_SNA;
const PF_DECNET		= PLATFORM_AF_DECNET;
const PF_DLI		= PLATFORM_AF_DLI;
const PF_LAT		= PLATFORM_AF_LAT;
const PF_HYLINK		= PLATFORM_AF_HYLINK;
const PF_APPLETALK	= PLATFORM_AF_APPLETALK;
const PF_ROUTE		= PLATFORM_AF_ROUTE;
const PF_LINK		= PLATFORM_AF_LINK;
const PF_XTP		= PLATFORM_PSEUDO_AF_XTP;	// really just proto family, no AF
const PF_COIP		= PLATFORM_AF_COIP;
const PF_CNT		= PLATFORM_AF_CNT;
const PF_SIP		= PLATFORM_AF_SIP;
const PF_IPX		= PLATFORM_AF_IPX;
const PF_RTIP		= PLATFORM_PSEUDO_AF_RTIP;	// same format as AF_INET
const PF_PIP		= PLATFORM_PSEUDO_AF_PIP;
const PF_ISDN		= PLATFORM_AF_ISDN;
const PF_KEY		= PLATFORM_PSEUDO_AF_KEY;
const PF_INET6		= PLATFORM_AF_INET6;
const PF_NATM		= PLATFORM_AF_NATM;
const PF_ATM		= PLATFORM_AF_ATM;
const PF_NETGRAPH	= PLATFORM_AF_NETGRAPH;
const PF_SLOW		= PLATFORM_AF_SLOW;
const PF_SCLUSTER	= PLATFORM_AF_SCLUSTER;
const PF_ARP		= PLATFORM_AF_ARP;
const PF_BLUETOOTH	= PLATFORM_AF_BLUETOOTH;
const PF_IEEE80211	= PLATFORM_AF_IEEE80211;
const PF_NETLINK	= PLATFORM_AF_NETLINK;
const PF_INET_SDP	= PLATFORM_AF_INET_SDP;
const PF_INET6_SDP	= PLATFORM_AF_INET6_SDP;
const PF_DIVERT		= PLATFORM_AF_DIVERT;
const PF_IPFWLOG	= PLATFORM_AF_IPFWLOG;
const PF_MAX		= PLATFORM_AF_MAX;

// TODO: pickup from socket.h at #; also look at pool.h for what need to be implemented

//Maximum queue length specifiable by listen.
const int SOMAXCONN = 128;

// POLLIN through POLLNVAL are predefined by lib/std/net/os/posix.c3
const CUShort POLLRDNORM	= 0x0040;		//  non-OOB/URG data available 
const CUShort POLLWRNORM	= POLLOUT;		//  no write type differentiation 
const CUShort POLLRDBAND	= 0x0080;		//  OOB/Urgent readable data 
const CUShort POLLWRBAND	= 0x0100;		//  OOB/Urgent data can be written 
const CUShort POLLINIGNEOF	= 0x2000;		//  like POLLIN, except ignore EOF 
const CUShort POLLRDHUP		= 0x4000;		//  half shut down 



const CInt MSG_OOB				= 0x00000001;	// process out-of-band data 
const CInt MSG_PEEK				= 0x00000002;	// peek at incoming message 
const CInt MSG_DONTROUTE		= 0x00000004;	// send without using routing tables 
const CInt MSG_EOR				= 0x00000008;	// data completes record 
const CInt MSG_TRUNC			= 0x00000010;	// data discarded before delivery 
const CInt MSG_CTRUNC			= 0x00000020;	// control data lost before delivery 
const CInt MSG_WAITALL			= 0x00000040;	// wait for full request or error 
const CInt MSG_DONTWAIT			= 0x00000080;	// this message should be nonblocking 
const CInt MSG_EOF				= 0x00000100;	// data completes connection 
const CInt MSG_NOTIFICATION		= 0x00002000;	// SCTP notification 
const CInt MSG_NBIO				= 0x00004000;	// FIONBIO mode, used by fifofs 
const CInt MSG_COMPAT			= 0x00008000;	// used in sendit() 
const CInt MSG_NOSIGNAL			= 0x00020000;	// do not generate SIGPIPE on EOF 
const CInt MSG_CMSG_CLOEXEC		= 0x00040000;	// make received fds close-on-exec 
const CInt MSG_WAITFORONE		= 0x00080000;	// for recvmmsg() 
const CInt MSG_CMSG_CLOFORK		= 0x00400000;	// make received fds close-on-fork 


const PLATFORM_O_NONBLOCK = SOCK_NONBLOCK;


---
./os/linux.c3
---
module std::net::os @if(env::LINUX);
import libc;

const AIFamily PLATFORM_AF_AX25         = 3;
const AIFamily PLATFORM_AF_IPX          = 4;
const AIFamily PLATFORM_AF_APPLETALK    = 5;
const AIFamily PLATFORM_AF_NETROM       = 6;
const AIFamily PLATFORM_AF_BRIDGE       = 7;
const AIFamily PLATFORM_AF_AAL5         = 8;
const AIFamily PLATFORM_AF_X25          = 9;
const AIFamily PLATFORM_AF_INET6        = 10;

const PLATFORM_O_NONBLOCK = 0o4000;

// https://github.com/torvalds/linux/blob/master/include/uapi/asm-generic/socket.h
const int SOL_SOCKET = 1;

const int SO_DEBUG                   = 1; // turn on debugging info recording
const int SO_REUSEADDR               = 2; // allow local address reuse
const int SO_TYPE                    = 3;
const int SO_ERROR                   = 4;
const int SO_DONTROUTE               = 5; // just use interface addresses
const int SO_BROADCAST               = 6; // permit sending of broadcast msgs
const int SO_SNDBUF                  = 7; // Send buffer size
const int SO_RCVBUF                  = 8; // Receive buffer size
const int SO_KEEPALIVE               = 9; // keep connections alive
const int SO_OOBINLINE	             = 10; // leave received OOB data in line
const int SO_NO_CHECK                = 11;
const int SO_PRIORITY                = 12;
const int SO_LINGER	                 = 13; // linger on close if data present (in ticks)
const int SO_BSDCOMPAT               = 14;
const int SO_REUSEPORT               = 15; // allow local address & port reuse
const int SO_RCVLOWAT                = 18;
const int SO_SNDLOWAT                = 19;
const int SO_RCVTIMEO                = 20; // IMPORTANT Verify before use
const int SO_SNDTIMEO                = 21; // IMPORTANT Verify before use
const int SO_BINDTODEVICE            = 25;
const int SO_ATTACH_FILTER           = 26;
const int SO_DETACH_FILTER           = 27;
const int SO_PEERNAME                = 28;
const int SO_TIMESTAMP	             = 29; // IMPORTANT Verify before use timestamp received dgram traffic
const int SO_ACCEPTCONN              = 30;
const int SO_PEERSEC                 = 31;
const int SO_SNDBUFFORCE             = 32;
const int SO_RCVBUFFORCE             = 33;
const int SO_PASSSEC                 = 34;
const int SO_MARK                    = 36;
const int SO_PROTOCOL                = 38;
const int SO_DOMAIN                  = 39;
const int SO_RXQ_OVFL                = 40;
const int SO_WIFI_STATUS             = 41;
const int SO_PEEK_OFF                = 42;
const int SO_NOFCS                   = 43;
const int SO_LOCK_FILTER             = 44;
const int SO_SELECT_ERR_QUEUE        = 45;
const int SO_BUSY_POLL               = 46;
const int SO_MAX_PACING_RATE         = 47;
const int SO_BPF_EXTENSIONS          = 48;
const int SO_INCOMING_CPU            = 49;
const int SO_ATTACH_BPF              = 50;
const int SO_ATTACH_REUSEPORT_CBPF   = 51;
const int SO_ATTACH_REUSEPORT_EBPF   = 52;
const int SO_CNX_ADVICE              = 53;
const int SO_MEMINFO                 = 55;
const int SO_INCOMING_NAPI_ID        = 56;
const int SO_COOKIE                  = 57;
const int SO_PEERGROUPS              = 59;
const int SO_ZEROCOPY                = 60;
const int SO_TXTIME                  = 61;
const int SO_BINDTOIFINDEX           = 62;
const int SO_DETACH_REUSEPORT_BPF    = 68;
const int SO_PREFER_BUSY_POLL        = 69;
const int SO_BUSY_POLL_BUDGET        = 70;
const int SO_NETNS_COOKIE            = 71;
const int SO_BUF_LOCK                = 72;
const int SO_RESERVE_MEM             = 73;
const int SO_TXREHASH                = 74;
const int SO_RCVMARK                 = 75;
const int SO_PASSPIDFD               = 76;
const int SO_PEERPIDFD               = 77;

const CUShort POLLRDNORM              = 0x0040;
const CUShort POLLRDBAND              = 0x0080;
const CUShort POLLWRNORM              = 0x0100;
const CUShort POLLWRBAND              = 0x0200;
const CUShort POLLMSG                 = 0x0400;
const CUShort POLLREMOVE              = 0x1000;
const CUShort POLLRDHUP               = 0x2000;
const CUShort POLLFREE                = 0x4000;
const CUShort POLL_BUSY_LOOP          = 0x8000;

const CInt MSG_PEEK = 0x0002;

---
./os/netbsd.c3
---
module std::net::os @if(env::NETBSD);
import libc;

const AIFamily PLATFORM_AF_UNSPEC          = 0;                 // unspecified
const AIFamily PLATFORM_AF_LOCAL           = 1;                 // local to host
const AIFamily PLATFORM_AF_UNIX            = PLATFORM_AF_LOCAL; // backward compatibility
const AIFamily PLATFORM_AF_INET            = 2;                 // internetwork: UDP, TCP, etc.
const AIFamily PLATFORM_AF_IMPLINK         = 3;                 // arpanet imp addresses
const AIFamily PLATFORM_AF_PUP             = 4;                 // pup protocols: e.g. BSP
const AIFamily PLATFORM_AF_CHAOS           = 5;                 // mit CHAOS protocols
const AIFamily PLATFORM_AF_NS              = 6;                 // XEROX NS protocols
const AIFamily PLATFORM_AF_ISO             = 7;                 // ISO protocols
const AIFamily PLATFORM_AF_OSI             = PLATFORM_AF_ISO;
const AIFamily PLATFORM_AF_ECMA            = 8;                 // european computer manufacturers
const AIFamily PLATFORM_AF_DATAKIT         = 9;                 // datakit protocols
const AIFamily PLATFORM_AF_CCITT           = 10;                // CCITT protocols, X.25 etc
const AIFamily PLATFORM_AF_SNA             = 11;                // IBM SNA
const AIFamily PLATFORM_AF_DECNET          = 12;                // DECnet
const AIFamily PLATFORM_AF_DLI             = 13;                // DEC Direct data link interface
const AIFamily PLATFORM_AF_LAT             = 14;                // LAT
const AIFamily PLATFORM_AF_HYLINK          = 15;                // NSC Hyperchannel
const AIFamily PLATFORM_AF_APPLETALK       = 16;                // Apple Talk
const AIFamily PLATFORM_AF_OROUTE          = 17;                // Internal Routing Protocol
const AIFamily PLATFORM_AF_LINK            = 18;                // Link layer interface
const AIFamily PLATFORM_PSEUDO_AF_XTP      = 19;                // eXpress Transfer Protocol (no AF)
const AIFamily PLATFORM_AF_COIP            = 20;                // connection-oriented IP, aka ST II
const AIFamily PLATFORM_AF_CNT             = 21;                // Computer Network Technology
const AIFamily PLATFORM_PSEUDO_AF_RTIP     = 22;                // Help Identify RTIP packets
const AIFamily PLATFORM_AF_IPX             = 23;                // Novell Internet Protocol
const AIFamily PLATFORM_AF_INET6           = 24;                // IP version 6
const AIFamily PLATFORM_PSEUDO_AF_PIP      = 25;                // Help Identify PIP packets
const AIFamily PLATFORM_AF_ISDN            = 26;                // Integrated Services Digital Networ
const AIFamily PLATFORM_AF_E164            = PLATFORM_AF_ISDN;  // CCITT E.164 recommendation
const AIFamily PLATFORM_AF_NATM            = 27;                // native ATM access
const AIFamily PLATFORM_AF_ARP             = 28;                // (rev.) addr. res. prot. (RFC 826)
const AIFamily PLATFORM_PSEUDO_AF_KEY      = 29;                // Internal key management protocol
const AIFamily PLATFORM_PSEUDO_AF_HDRCMPLT = 30;                /* Used by BPF to not rewrite hdrs
                                                                 * in interface output routine */
const AIFamily PLATFORM_AF_BLUETOOTH       = 31;                // Bluetooth: HCI, SCO, L2CAP, RFCOMM
const AIFamily PLATFORM_AF_IEEE80211       = 32;                // IEEE80211
const AIFamily PLATFORM_AF_MPLS            = 33;                // MultiProtocol Label Switching
const AIFamily PLATFORM_AF_ROUTE           = 34;                // Internal Routing Protocol
const AIFamily PLATFORM_AF_CAN             = 35;
const AIFamily PLATFORM_AF_ETHER           = 36;
const AIFamily PLATFORM_AF_MAX             = 37;

const int SOL_SOCKET = 0xFFFF;

const int SO_DEBUG        = 0x0001;    // turn on debugging info recording
const int SO_ACCEPTCONN   = 0x0002;    // socket has had listen()
const int SO_REUSEADDR    = 0x0004;    // allow local address reuse
const int SO_KEEPALIVE    = 0x0008;    // keep connections alive
const int SO_DONTROUTE    = 0x0010;    // just use interface addresses
const int SO_BROADCAST    = 0x0020;    // permit sending of broadcast msgs
const int SO_USELOOPBACK  = 0x0040;    // bypass hardware when possible
const int SO_LINGER       = 0x0080;    // linger on close if data present
const int SO_OOBINLINE    = 0x0100;    // leave received OOB data in line
const int SO_REUSEPORT    = 0x0200;    // allow local address & port reuse
const int SO_NOSIGPIPE    = 0x0800;    // no SIGPIPE from EPIPE
const int SO_ACCEPTFILTER = 0x1000;    // there is an accept filter
const int SO_TIMESTAMP    = 0x2000;    // timestamp received dgram traffic
const int SO_RERROR       = 0x4000;    // Keep track of receive errors

// additional
const int SO_SNDBUF     = 0x1001;      // send buffer size
const int SO_RCVBUF     = 0x1002;      // receive buffer size
const int SO_SNDLOWAT   = 0x1003;      // send low-water mark
const int SO_RCVLOWAT   = 0x1004;      // receive low-water mark
const int SO_ERROR      = 0x1007;      // get error status and clear
const int SO_TYPE       = 0x1008;      // get socket type
const int SO_OVERFLOWED = 0x1009;      // datagrams: return packets dropped

const int SO_NOHEADER   = 0x100a;      /* user supplies no header to kernel;
                                        * kernel removes header and supplies
                                        * payload
                                        */
const int SO_SNDTIMEO   = 0x100b;       // send timeout
const int SO_RCVTIMEO   = 0x100c;       // receive timeout

// POLLIN through POLLNVAL are predefined by lib/std/net/os/posix.c3
const CUShort POLLRDNORM = 0x0040;
const CUShort POLLWRNORM = POLLOUT;
const CUShort POLLRDBAND = 0x0080;
const CUShort POLLWRBAND = 0x0100;

const CInt MSG_OOB          = 0x0001;    // process out-of-band data
const CInt MSG_PEEK         = 0x0002;    // peek at incoming message
const CInt MSG_DONTROUTE    = 0x0004;    // send without using routing tables
const CInt MSG_EOR          = 0x0008;    // data completes record
const CInt MSG_TRUNC        = 0x0010;    // data discarded before delivery
const CInt MSG_CTRUNC       = 0x0020;    // control data lost before delivery
const CInt MSG_WAITALL      = 0x0040;    // wait for full request or error
const CInt MSG_DONTWAIT     = 0x0080;    // this message should be nonblocking
const CInt MSG_BCAST        = 0x0100;    // this message was rcvd using link-level brdcst
const CInt MSG_MCAST        = 0x0200;    // this message was rcvd using link-level mcast
const CInt MSG_NOSIGNAL     = 0x0400;    // do not generate SIGPIPE on EOF
const CInt MSG_CMSG_CLOEXEC = 0x0800;    // close on exec receiving fd
const CInt MSG_NBIO         = 0x1000;    // use non-blocking I/O
const CInt MSG_WAITFORONE   = 0x2000;    // recvmmsg() wait for one message
const CInt MSG_NOTIFICATION = 0x4000;    // SCTP notification

// socket creation options
const SOCK_CLOEXEC      = 0x10000000;    // set close on exec on socket
const SOCK_NONBLOCK     = 0x20000000;    // set non blocking i/o socket
const SOCK_NOSIGPIPE    = 0x40000000;    // don't send sigpipe
const SOCK_FLAGS_MASK   = 0xf0000000;    // flags mask

const PLATFORM_O_NONBLOCK = SOCK_NONBLOCK;


---
./os/openbsd.c3
---
module std::net::os @if(env::OPENBSD);
import libc;

// for most of this, see OpenBSD /usr/include/sys/socket.h
const AIFlags AI_EXT                    = 0x8;
const AIFlags AI_NUMERICSERV            = 0x10;
const AIFlags AI_FQDN                   = 0x20;
const AIFlags AI_ADDRCONFIG             = 0x40;

const AIFamily PLATFORM_AF_LOCAL                = AF_UNIX;         // draft POSIX compatibility
const AIFamily PLATFORM_AF_IMPLINK              =  3;              // arpanet imp addresses
const AIFamily PLATFORM_AF_PUP                  =  4;              // pup protocols: e.g. BSP
const AIFamily PLATFORM_AF_CHAOS                =  5;              // mit CHAOS protocols
const AIFamily PLATFORM_AF_NS                   =  6;              // XEROX NS protocols
const AIFamily PLATFORM_AF_ISO                  =  7;              // ISO protocols
const AIFamily PLATFORM_AF_OSI                  = PLATFORM_AF_ISO;
const AIFamily PLATFORM_AF_ECMA                 =  8;              // european computer manufacturers
const AIFamily PLATFORM_AF_DATAKIT              =  9;              // datakit protocols
const AIFamily PLATFORM_AF_CCITT                = 10;              // CCITT protocols, X.25 etc
const AIFamily PLATFORM_AF_SNA                  = 11;              // IBM SNA
const AIFamily PLATFORM_AF_DECNET               = 12;              // DECnet
const AIFamily PLATFORM_AF_DLI                  = 13;              // DEC Direct data link interface
const AIFamily PLATFORM_AF_LAT                  = 14;              // LAT
const AIFamily PLATFORM_AF_HYLINK               = 15;              // NSC Hyperchannel
const AIFamily PLATFORM_AF_APPLETALK            = 16;              // Apple Talk
const AIFamily PLATFORM_AF_ROUTE                = 17;              // Internal Routing Protocol
const AIFamily PLATFORM_AF_LINK                 = 18;              // Link layer interface
const AIFamily PLATFORM_PSEUDO_AF_XTP           = 19;              // eXpress Transfer Protocol (no AF)
const AIFamily PLATFORM_AF_COIP                 = 20;              // connection-oriented IP, aka ST II
const AIFamily PLATFORM_AF_CNT                  = 21;              // Computer Network Technology
const AIFamily PLATFORM_PSEUDO_AF_RTIP          = 22;              // Help Identify RTIP packets
const AIFamily PLATFORM_AF_IPX                  = 23;              // Novell Internet Protocol
const AIFamily PLATFORM_AF_INET6                = 24;              // IPv6
const AIFamily PLATFORM_PSEUDO_AF_PIP           = 25;              // Help Identify PIP packets
const AIFamily PLATFORM_AF_ISDN                 = 26;              // Integrated Services Digital Network*/
const AIFamily PLATFORM_AF_E164                 = PLATFORM_AF_ISDN;         // CCITT E.164 recommendation
const AIFamily PLATFORM_AF_NATM                 = 27;              // native ATM access
const AIFamily PLATFORM_AF_ENCAP                = 28;
const AIFamily PLATFORM_AF_SIP                  = 29;              // Simple Internet Protocol
const AIFamily PLATFORM_AF_KEY                  = 30;
const AIFamily PLATFORM_PSEUDO_AF_HDRCMPLT      = 31;           // Used by BPF to not rewrite headers in interface output routine
const AIFamily PLATFORM_AF_BLUETOOTH            = 32;              // Bluetooth
const AIFamily PLATFORM_AF_MPLS                 = 33;              // MPLS
const AIFamily PLATFORM_PSEUDO_AF_PFLOW         = 34;              // pflow
const AIFamily PLATFORM_PSEUDO_AF_PIPEX         = 35;              // PIPEX
const AIFamily PLATFORM_AF_FRAME                = 36;              // frame (Ethernet) sockets
const AIFamily PLATFORM_AF_MAX                  = 37;

// see: https://github.com/openbsd/src/blob/1ca4dc792538d17b4c2bd71550f68070505fd7b9/sys/sys/socket.h#L157
const int SOL_SOCKET = 0xFFFF;

const int SO_DEBUG        = 0x0001;   // turn on debugging info recording
const int SO_ACCEPTCONN   = 0x0002;   // socket has had listen()
const int SO_REUSEADDR    = 0x0004;   // allow local address reuse
const int SO_KEEPALIVE    = 0x0008;   // keep connections alive
const int SO_DONTROUTE    = 0x0010;   // just use interface addresses
const int SO_BROADCAST    = 0x0020;   // permit sending of broadcast msgs
const int SO_USELOOPBACK  = 0x0040;   // bypass hardware when possible
const int SO_LINGER       = 0x0080;   // linger on close if data present
const int SO_OOBINLINE    = 0x0100;   // leave received OOB data in line
const int SO_REUSEPORT    = 0x0200;   // allow local address & port reuse
const int SO_TIMESTAMP    = 0x0800;   // timestamp received dgram traffic
const int SO_BINDANY      = 0x1000;   // allow bind to any address
const int SO_ZEROIZE      = 0x2000;   // zero out all mbufs sent over socket

// additional
const int SO_SNDBUF       = 0x1001;   // send buffer size
const int SO_RCVBUF       = 0x1002;   // receive buffer size
const int SO_SNDLOWAT     = 0x1003;   // send low-water mark
const int SO_RCVLOWAT     = 0x1004;   // receive low-water mark
const int SO_SNDTIMEO     = 0x1005;   // send timeout
const int SO_RCVTIMEO     = 0x1006;   // receive timeout
const int SO_ERROR        = 0x1007;   // get error status and clear
const int SO_TYPE         = 0x1008;   // get socket type
const int SO_NETPROC      = 0x1020;   // multiplex; network processing
const int SO_RTABLE       = 0x1021;   // routing table to be used
const int SO_PEERCRED     = 0x1022;   // get connect-time credentials
const int SO_SPLICE       = 0x1023;   // splice data to other socket
const int SO_DOMAIN       = 0x1024;   // get socket domain
const int SO_PROTOCOL     = 0x1025;   // get socket protocol

// POLLIN through POLLNVAL are predefined by lib/std/net/os/posix.c3
const CUShort POLLRDNORM            = 0x0040;
const CUShort POLLNORM              = POLLRDNORM;
const CUShort POLLWRNORM            = POLLOUT;
const CUShort POLLRDBAND            = 0x0080;
const CUShort POLLWRBAND            = 0x0100;

const CInt MSG_OOB                 = 0x1;    // process out-of-band data
const CInt MSG_PEEK                = 0x2;    // peek at incoming message
const CInt MSG_DONTROUTE           = 0x4;    // send without using routing tables
const CInt MSG_EOR                 = 0x8;    // data completes record
const CInt MSG_TRUNC               = 0x10;   // data discarded before delivery
const CInt MSG_CTRUNC              = 0x20;   // control data lost before delivery
const CInt MSG_WAITALL             = 0x40;   // wait for full request or error
const CInt MSG_DONTWAIT            = 0x80;   // this message should be nonblocking
const CInt MSG_BCAST               = 0x100;  // this message rec'd as broadcast
const CInt MSG_MCAST               = 0x200;  // this message rec'd as multicast
const CInt MSG_NOSIGNAL            = 0x400;  // do not send SIGPIPE
const CInt MSG_CMSG_CLOEXEC        = 0x800;  // set FD_CLOEXEC on received fds
const CInt MSG_WAITFORONE          = 0x1000; // nonblocking but wait for one msg

// socket creation options
const SOCK_CLOEXEC                  = 0x8000; // set FD_CLOEXEC
const SOCK_NONBLOCK                 = 0x4000; // set O_NONBLOCK
const SOCK_NONBLOCK_INHERIT         = 0x2000; // inherit O_NONBLOCK from listener
const SOCK_DNS                      = 0x1000; // set SS_DNS

const PLATFORM_O_NONBLOCK = SOCK_NONBLOCK;


---
./os/posix.c3
---
module std::net::os @if(env::POSIX && SUPPORTS_INET);
import std::io, libc;

const int F_GETFL = 3;
const int F_SETFL = 4;

typedef NativeSocket = inline Fd;

struct Posix_pollfd
{
	CInt fd;
	CUShort events;
	CUShort revents;
}

alias Posix_nfds_t = CUInt;

extern fn CInt connect(NativeSocket socket, SockAddrPtr address, Socklen_t address_len);
extern fn NativeSocket socket(AIFamily af, AISockType type, AIProtocol ip_protocol);
extern fn int fcntl(NativeSocket socket, int cmd, ...);
extern fn CInt bind(NativeSocket socket, SockAddrPtr address, Socklen_t address_len);
extern fn CInt listen(NativeSocket socket, CInt backlog);
extern fn NativeSocket accept(NativeSocket socket, SockAddrPtr address, Socklen_t* address_len);
extern fn CInt poll(Posix_pollfd* fds, Posix_nfds_t nfds, CInt timeout);
extern fn CInt socketpair(AIFamily domain, AISockType type, CInt protocol, NativeSocket[2]* sv);

const CUShort POLLIN      = 0x0001;
const CUShort POLLPRI     = 0x0002;
const CUShort POLLOUT     = 0x0004;
const CUShort POLLERR     = 0x0008;
const CUShort POLLHUP     = 0x0010;
const CUShort POLLNVAL    = 0x0020;

fn fault convert_error(Errno error)
{
	switch (error)
	{
		case EACCES: return io::NO_PERMISSION;
		case EADDRINUSE: return net::ADDRESS_IN_USE;
		case EALREADY: return net::CONNECTION_ALREADY_IN_PROGRESS;
		case EBADF: return net::BAD_SOCKET_DESCRIPTOR;
		case ECONNREFUSED: return net::CONNECTION_REFUSED;
		case ECONNRESET: return net::CONNECTION_RESET;
		case EISCONN: return net::ALREADY_CONNECTED;
		case ENETUNREACH: return net::NETWORK_UNREACHABLE;
		case ENOTSOCK: return net::NOT_A_SOCKET;
		case EINTR: return io::INTERRUPTED;
		case EWOULDBLOCK: return io::WOULD_BLOCK;
		case EOPNOTSUPP: return net::OPERATION_NOT_SUPPORTED_ON_SOCKET;
		case ETIMEDOUT: return net::CONNECTION_TIMED_OUT;
		default: return io::GENERAL_ERROR;
	}
}

fn fault socket_error()
{
	return convert_error(libc::errno());
}

macro bool NativeSocket.is_valid(self)
{
	return (iptr)self >= 0;
}

macro void? NativeSocket.close(self)
{
	if (libc::close(self))
	{
		if (libc::errno() == EBADF) return net::INVALID_SOCKET~;
		return net::GENERAL_ERROR~;
	}
}

macro void? NativeSocket.set_non_blocking(self, bool non_blocking)
{
	int flags = fcntl(self, F_GETFL, 0);
	if (non_blocking)
	{
		if (flags & O_NONBLOCK) return;
		flags |= O_NONBLOCK;
	}
	else
	{
		if (!(flags & O_NONBLOCK)) return;
		flags &= ~(int)O_NONBLOCK;
	}
	if (fcntl(self, F_SETFL, flags) == -1)
	{
		if (libc::errno() == EBADF) return net::INVALID_SOCKET~;
		return net::GENERAL_ERROR~;
	}
}

macro bool NativeSocket.is_non_blocking(self)
{
	return fcntl(self, F_GETFL, 0) & O_NONBLOCK != 0;
}


---
./os/win32.c3
---
module std::net::os @if(env::WIN32);
import std::os, std::io, libc, std::thread;
import std::core::mem;
import std::os::win32;



const AIFamily PLATFORM_AF_IPX          = 6;
const AIFamily PLATFORM_AF_APPLETALK    = 16;
const AIFamily PLATFORM_AF_NETBIOS      = 17;
const AIFamily PLATFORM_AF_INET6        = 23;
const AIFamily PLATFORM_AF_IRDA         = 26;
const AIFamily PLATFORM_AF_BTH          = 32;

const int FIONREAD = 1074030207;
const int FIONBIO = -2147195266;
const int FIOASYNC = -2147195267;

typedef NativeSocket = inline Win32_SOCKET;

extern fn CInt ioctlsocket(NativeSocket, CLong cmd, CULong *argp);
extern fn WSAError closesocket(NativeSocket);
extern fn NativeSocket socket(AIFamily af, AISockType type, AIProtocol ip_protocol);
extern fn int connect(NativeSocket, SockAddrPtr address, Socklen_t address_len);
extern fn int bind(NativeSocket, SockAddrPtr address, Socklen_t address_len);
extern fn int listen(NativeSocket, int backlog);
extern fn NativeSocket accept(NativeSocket, SockAddrPtr address, Socklen_t* address_len);
extern fn CInt getsockname(NativeSocket socket, SockAddrPtr address, Socklen_t* address_len);

char[408] wsa_data @local;
int wsa_init @local;

macro void? start_wsa()
{
	if (mem::compare_exchange(&wsa_init, 0, 1) == 0)
	{
		Win32_WORD version = 0x0202;
	    CInt wsa_error = win32::wsaStartup(version, &wsa_data);
		if (wsa_error > 0)
		{
			mem::@atomic_store(wsa_init, 0);
			return os::socket_error()~;
		}
	}
}

fn void close_wsa()
{
	if (mem::compare_exchange(&wsa_init, 1, 0) == 1)
	{
		win32::wsaCleanup();
		mem::@atomic_store(wsa_init, 0);
	}
}

macro bool NativeSocket.is_valid(self)
{
	return self != (NativeSocket)(uptr)-1;
}

fn void? NativeSocket.set_non_blocking(self, bool non_blocking)
{
	if (ioctlsocket(self, win32::FIONBIO, &&(CULong)non_blocking))
	{
		return socket_error()~;
	}
}

macro void? NativeSocket.close(self)
{
	WSAError error = closesocket(self);
	if (error) return convert_error(error)~;
}

// https://github.com/wine-mirror/wine/blob/master/include/winsock.h
const int SOL_SOCKET              = 0xffff;
const int SO_DEBUG                = 0x0001;
const int SO_ACCEPTCONN           = 0x0002;
const int SO_REUSEADDR            = 0x0004;
const int SO_KEEPALIVE            = 0x0008;
const int SO_DONTROUTE            = 0x0010;
const int SO_BROADCAST            = 0x0020;
const int SO_USELOOPBACK          = 0x0040;
const int SO_LINGER               = 0x0080;
const int SO_OOBINLINE            = 0x0100;
const int SO_SNDBUF               = 0x1001;
const int SO_RCVBUF               = 0x1002;
const int SO_SNDLOWAT             = 0x1003;
const int SO_RCVLOWAT             = 0x1004;
const int SO_SNDTIMEO             = 0x1005;
const int SO_RCVTIMEO             = 0x1006;
const int SO_ERROR                = 0x1007;
const int SO_TYPE                 = 0x1008;

fn fault convert_error(WSAError error)
{
	switch (error)
	{
		case wsa::NOTINITIALISED: return net::SOCKETS_NOT_INITIALIZED;
		case wsa::ENETDOWN: return net::NETWORK_UNREACHABLE;
		case wsa::INVALID_HANDLE: return net::BAD_SOCKET_DESCRIPTOR;
		case wsa::EACCESS: return io::NO_PERMISSION;
		case wsa::EINPROGRESS: return net::STILL_PROCESSING_CALLBACK;
		case wsa::EADDRINUSE: return net::ADDRESS_IN_USE;
		case wsa::EALREADY: return net::CONNECTION_ALREADY_IN_PROGRESS;
		case wsa::EBADF: return net::BAD_SOCKET_DESCRIPTOR;
		case wsa::EINTR: return io::INTERRUPTED;
		case wsa::EWOULDBLOCK: return io::WOULD_BLOCK;
		case wsa::ECONNREFUSED: return net::CONNECTION_REFUSED;
		case wsa::EISCONN: return net::ALREADY_CONNECTED;
		case wsa::ENETUNREACH: return net::NETWORK_UNREACHABLE;
		case wsa::ENOTSOCK: return net::NOT_A_SOCKET;
		case wsa::EOPNOTSUPP: return net::OPERATION_NOT_SUPPORTED_ON_SOCKET;
		case wsa::ETIMEDOUT: return net::CONNECTION_TIMED_OUT;
		case wsa::ECONNRESET: return net::CONNECTION_RESET;
		default: return io::GENERAL_ERROR;
	}
}

fn fault socket_error()
{
	return convert_error(win32::wsaGetLastError());
}

const CUShort POLLIN      = win32::POLLIN;
const CUShort POLLPRI     = win32::POLLPRI;
const CUShort POLLOUT     = win32::POLLOUT;
const CUShort POLLERR     = win32::POLLERR;
const CUShort POLLHUP     = win32::POLLHUP;
const CUShort POLLNVAL    = win32::POLLNVAL;
const CUShort POLLRDNORM  = win32::POLLRDNORM;
const CUShort POLLRDBAND  = win32::POLLRDBAND;
const CUShort POLLWRNORM  = win32::POLLWRNORM;
const CUShort POLLWRBAND  = win32::POLLWRBAND;

const int MSG_PEEK = 0x0002;

---
