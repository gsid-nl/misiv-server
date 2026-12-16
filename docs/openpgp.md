# OpenPGP keys

Who wants to send somebody encrypted mail needs their public key. The server gives the keys of its
addresses to programs that ask for them, such as GnuPG, Thunderbird and Misiv. They ask the domain of
the address, over HTTPS: that is called a Web Key Directory. So nobody has to send keys around, or to
look for them on a key server where anybody can put anything.

The server only has public keys. It encrypts nothing itself, and cannot read what is encrypted.

## Publish a key

```sh
gpg --export ada@example.com | misiv-server openpgp:add ada@example.com
misiv-server openpgp:remove ada@example.com
```

The key needs a user ID with that address. Only that one goes out, with the keys to encrypt and sign:
not the other addresses in the key, or a photo. A new key takes the place of the old one, and when the
address is removed its key is gone too.

A control panel does this with the [administration API](admin-api.md#openpgp-keys), and people do it
themselves with a mail program that can ([below](#for-mail-programs)).

## The name in DNS

Programs ask `https://openpgpkey.example.com`. When a domain has its first key, `misiv-server
domain:dns example.com` shows the record for that:

```
openpgpkey.example.com. 3600 IN CNAME mail.example.com.
```

The server then gets a certificate for that name by itself, like the one for its own name. It looks at
DNS within a minute of the first key, and when the record is not there yet less and less often, up to
once an hour. The log says when the certificate is there:

```sh
journalctl -u misiv-server | grep openpgpkey
```

Take the record away together with the last key. Programs that find the name look nowhere else.

Behind a web server, or with a certificate from somewhere else, `openpgpkey.example.com` needs a
certificate there. The web server passes on `/.well-known/openpgpkey/`, with the name that was asked
for in `Host`. It can also do that for `https://example.com` itself, and then there is no need for the
name in DNS: programs ask that when `openpgpkey.example.com` does not exist.

To see whether it works, from another machine:

```sh
gpg --auto-key-locate clear,nodefault,wkd --locate-keys ada@example.com
```

## For mail programs

The JMAP session has the capability `https://misiv.dev/jmap/openpgp`:

```json
{"keyUrl": "https://mail.example.com/jmap/openpgp/{address}", "maxSizeKey": 65536}
```

With the login of JMAP, a program can use that address for each address of the account:

| | |
|---|---|
| `GET` | the key that is published, in binary, or `404` |
| `PUT` | publish the key in the body, in binary or as text. `204`, or `400` with the reason in `detail` |
| `DELETE` | stop publishing it: `204` |

`maxSizeKey` is for what goes out. The key that is sent can be larger, because what others do not need
is left out.
