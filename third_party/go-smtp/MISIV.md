This is [go-smtp](https://github.com/emersion/go-smtp) v0.26.0, by its authors under the MIT
license in [LICENSE](LICENSE), without `cmd/` and the files for their CI.

Changed here, because reading a message took half of the processor time of receiving it:

- `data.go`: `dataReader.Read` copies the text up to the next dot at once instead of byte by byte.
- `lengthlimit_reader.go`: `lineLimitReader.Read` looks for the end of a line the same way.
- `conn.go`: the read buffer of a connection is 16 KB instead of 4 KB.
- `reader_test.go` is new: it compares the two readers with what they did before.

The plan is to offer this to go-smtp. When a release has it, this directory and the `replace`
in `go.mod` can go.
