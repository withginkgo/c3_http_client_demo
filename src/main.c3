module http_demo;

import std::io;
import std::net;

import util::inet;
import util::req;

faultdef EOF_ERROR;

fn void? write_all(Socket* sock, char[] data){
	usz sent=0;
	while(sent<data.len){
		usz n=sock.write(data[sent:data.len])!;
		if(n==0) return EOF_ERROR~;
		sent+=n;
	}
}

fn void? read_response(Socket* sock)
{
	char[4096] buf;

	while(true)
	{
		usz n = sock.read(buf[..])!;
		if(n==0) break;

		io::printn((String)buf[:n]);
	}
}

fn int main(String[] args)
{
	@pool(){
		String s;
		Url? u=url::parse(tmem,args[1]);
		if(catch err=u) {
			io::printn(err); 
			return -1;
		}
		io::printfn("url: %s", u);
		io::printfn("scheme: %s", u.scheme);
		io::printfn("host: %s", u.host);
		io::printfn("port: %s", u.port);
		io::printfn("path: %s", u.path);

		AddrInfo*? addrinfo=net::addrinfo(u.host,u.port,os::AF_UNSPEC,os::SOCK_STREAM);
		if(catch err=addrinfo){
			io::printn(err);
			return -1;
		}
		//io::printfn("addrinfo: %s %s %s %s %s", addrinfo.ai_flags,addrinfo.ai_family,addrinfo.ai_socktype,addrinfo.ai_protocol,addrinfo.ai_addrlen);;
		defer os::freeaddrinfo(addrinfo);

		InetAddress? ip = inet::inet_from_addrinfo(addrinfo);
		if (catch err = ip)
		{
			io::printn(err);
			return -1;
		}
		io::printn(ip);

		String request = req::string_to_request(tmem, u);
		io::printn(request);


		TcpSocket? sock=tcp::connect("127.0.0.1",8080);
		if(catch err = sock)
		{
			io::printfn("connect failed: %s", err);
        	return -1;
		}
		defer {
			if(catch err=sock.close()){
				io::printfn("failed to close sock: %s", err);
			}
		}

		if (catch err = write_all(&sock, request[..]))
    	{
        	io::printfn("write failed: %s", err);
        	return 1;
    	}
		if (catch err = read_response(&sock))
    	{
        	io::printfn("read failed: %s", err);
        	return 1;
    	}

	};

	return 0;
}
