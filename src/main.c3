module http_demo;

import std::io;
import std::net;

import util::inet;
import util::req;
import res;

faultdef EOF_ERROR;

fn void? write_all(Socket* sock, char[] data){
	usz sent=0;
	while(sent<data.len){
		usz n=sock.write(data[sent:data.len])!;
		if(n==0) return EOF_ERROR~;
		sent+=n;
	}
}

fn void? read_response(Socket* sock, HttpResponse* res)
{
	char[4096] buf;
	DString ds;
	ds.tinit(1024);
	usz index;

	while(true)
	{
		usz n = sock.read(buf[..])!;
		if(n==0) break;

		ds.append(buf[:n]);
		io::printfn("header dstring is:\r\n%s", ds);
		if(ds.str_view().contains("\r\n\r\n"))
		{
			index=ds.str_view().index_of("Content-Length: ")!;
			index += "Content-Length: ".len;
			break;
		}
	}
	// 【修复】寻找 '\r' 作为数字的结束位置，而不是硬编码 index+1
	usz end_index=index + ds.str_view()[index..].index_of("\r")!;
	usz length=(usz)ds.str_view().[index..end_index-1].to_int()!;
	usz header_index = ds.str_view().index_of("\r\n\r\n")!;

	usz outbound=ds.len()-(header_index+4);
	usz len=length-outbound;
	while(len>0)
	{
		usz n=sock.read(buf[..])!;
		ds.append(buf[:n]);
		len-=n;
	}


	String ds_str_view=ds.str_view();
	// 解析http状态码
	usz space1=ds_str_view.index_of(" ")!;
	usz space2=space1 + 1 + ds_str_view[space1+1..].index_of(" ")!;
	res.status=ds_str_view[space1+1..space2-1];
	io::printn(res.status);

	res.headers=ds_str_view[..header_index-1];
	res.version=ds_str_view[..space1-1];
	res.body=ds_str_view[header_index+4..];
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
		if(u.port==0)
		{
			if(u.scheme=="http")
			{
				u.port=80;
			}
			if(u.scheme=="https")
			{
				u.port=443;
			}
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
		io::printfn("ip is: %s",ip);

		String request = req::string_to_request(tmem, u);
		io::printfn("request is:\r\n%s", request);

		TcpSocket? sock=tcp::connect(u.host, u.port);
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

		HttpResponse res;
		if (catch err = read_response(&sock, &res))
    	{
        	io::printfn("read failed: %s", err);
        	return 1;
    	}

	};

	return 0;
}
