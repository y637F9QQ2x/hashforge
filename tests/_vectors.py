"""Known-answer vectors shared by several test modules."""

# Hash values of the ``block_api`` routine by Stephen Fewer in the Metasploit Framework
# (Rapid7, BSD-3-Clause), as published in its Windows payload sources.  Only these
# (module, function, hash) facts are used, as known answers; no Metasploit code is.
METASPLOIT_BLOCK_API = [
    ("kernel32.dll", "LoadLibraryA", 0x0726774C),
    ("kernel32.dll", "GetProcAddress", 0x7802F749),
    ("kernel32.dll", "VirtualAlloc", 0xE553A458),
    ("kernel32.dll", "ExitProcess", 0x56A2B5F0),
    ("kernel32.dll", "WinExec", 0x876F8B31),
    ("kernel32.dll", "CreateProcessA", 0x863FCC79),
    ("kernel32.dll", "WaitForSingleObject", 0x601D8708),
    ("kernel32.dll", "GetVersion", 0x9DBD95A6),
    ("kernel32.dll", "ExitThread", 0x0A2A1DE0),
    ("ntdll.dll", "RtlExitUserThread", 0x6F721347),
    ("ws2_32.dll", "WSAStartup", 0x006B8029),
    ("ws2_32.dll", "WSASocketA", 0xE0DF0FEA),
    ("ws2_32.dll", "connect", 0x6174A599),
    ("ws2_32.dll", "bind", 0x6737DBC2),
    ("ws2_32.dll", "listen", 0xFF38E9B7),
    ("ws2_32.dll", "accept", 0xE13BEC74),
    ("ws2_32.dll", "closesocket", 0x614D6E75),
    ("ws2_32.dll", "recv", 0x5FC8D902),
    ("ws2_32.dll", "send", 0x5F38EBC2),
    ("wininet.dll", "InternetOpenA", 0xA779563A),
    ("wininet.dll", "InternetConnectA", 0xC69F8957),
    ("wininet.dll", "HttpOpenRequestA", 0x3B2E55EB),
    ("wininet.dll", "HttpSendRequestA", 0x7B18062D),
    ("wininet.dll", "InternetReadFile", 0xE2899612),
]
