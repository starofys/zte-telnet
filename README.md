# zte-telnet

Small utility that enables telnet access on ZTE routers through the `webFac` and
`webFacEntry` endpoints and prints the resulting telnet credentials.

## Protocol branches

The response to `SendSq.gch?rand=<n>` selects the protocol branch:

| Branch | Response token | Key pool | SendInfo payload | CheckLoginAuth version |
| --- | --- | --- | --- | --- |
| A | none | `init` | skipped | 50 |
| B | `newrand=` | `ksB` | 12-word magic payload (48 bytes) | 50 |
| C | `re_rand=` | `kgA` | 34-word RSA payload (136 bytes) | 76 |

The M branch (`mipsrand=`) is not supported and returns an explicit error.
Protocol handling follows `qqiu13/Zte_Onu_go` for the A/B/C branches.

## Build

```sh
go build -o zte-telnet ./cmd
```

## Usage

```sh
./zte-telnet -addr http://192.168.1.1 -mac 00:07:29:55:35:57 -username CUAdmin -password CUAdmin
```

Flags:

- `-addr`: router address (default `http://192.168.1.1`)
- `-username`: router username (default `CUAdmin`)
- `-password`: router password (default `CUAdmin`)
- `-mac`: client PC MAC address in colon, dash, or plain hex form

## Tests

```sh
go test ./...
```