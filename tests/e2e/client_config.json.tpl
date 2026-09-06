{
    "profiles": [
        {
            "profileName": "default",
            "user": {
                "name": "@MIERU_USER@",
                "password": "@MIERU_PASSWORD@"
            },
            "servers": [
                {
                    "ipAddress": "127.0.0.1",
                    "domainName": "",
                    "portBindings": [
                        {
                            "port": @PORT_SERVER@,
                            "protocol": "TCP"
                        }@UDP_PORT_BINDING@
                    ]
                }
            ],
            "mtu": 1400,
            "multiplexing": {
                "level": "MULTIPLEXING_HIGH"
            },
            "handshakeMode": "HANDSHAKE_NO_WAIT"
        }
    ],
    "activeProfile": "default",
    "rpcPort": @PORT_RPC@,
    "socks5Port": @PORT_SOCKS5@,
    "loggingLevel": "DEBUG",
    "socks5ListenLAN": false,
    "advancedSettings": {
        "noCheckUpdate": true
    }
}
