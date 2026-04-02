module util::req;

import std::core::string;
import std::net::url;

fn String string_to_request(Allocator allocator, Url url){
	return string::format(allocator, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", url.host);
}