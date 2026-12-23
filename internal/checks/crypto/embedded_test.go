package crypto

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/corefense-security/trowl/internal/pyjson"
)

// elfOf wraps blobs the way a compiler might lay out .rodata: an ELF header, some code-like
// filler, and the blobs with junk between them. etype 1 is ET_REL (a kernel module), 3 ET_DYN.
func elfOf(etype byte, blobs ...[]byte) []byte {
	var b bytes.Buffer
	b.Write([]byte("\x7fELF\x02\x01\x01"))
	b.Write(make([]byte, 9))
	b.Write([]byte{etype, 0})
	filler := make([]byte, 4096)
	rand.Read(filler)
	b.Write(filler)
	for _, blob := range blobs {
		b.Write(blob)
		b.Write([]byte("\x00some_symbol_name\x00"))
		b.Write(filler[:512])
	}
	return b.Bytes()
}

func ecSEC1(t *testing.T, c elliptic.Curve) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(ecKey(t, c))
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pkcs8DER(t *testing.T, k any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestEmbeddedKeys(t *testing.T) {
	rsaPEM := pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey(t, 2048)))
	// Base64 run straight into the armour, as GnuTLS keeps some of its keys.
	oneLine := bytes.ReplaceAll(pemOf("EC PRIVATE KEY", ecSEC1(t, elliptic.P224())), []byte("\n"), nil)
	p384 := ecSEC1(t, elliptic.P384())
	ed := pkcs8DER(t, edKey(t))
	p256 := pkcs8DER(t, ecKey(t, elliptic.P256()))
	// An RSA key with a flipped bit in its modulus parses as ASN.1 but fails n = p·q.
	broken := x509.MarshalPKCS1PrivateKey(rsaKey(t, 1024))
	broken[20] ^= 0x01
	// A SEC1 key whose stored public point belongs to another key.
	mismatched := ecSEC1(t, elliptic.P256())
	other := ecSEC1(t, elliptic.P256())
	copy(mismatched[len(mismatched)-65:], other[len(other)-65:])

	data := elfOf(3, rsaPEM, oneLine, p384, ed, p256, broken, mismatched)
	got := EmbeddedKeys(data)
	want := []struct{ format, label string }{
		{"PEM", "RSA-2048"}, {"PEM", "EC P-224"}, {"DER", "EC P-384"}, {"DER", "Ed25519"}, {"DER", "EC P-256"},
	}
	if len(got) != len(want) {
		for _, e := range got {
			t.Logf("found %s %s at %d", e.Format, Label(e.key.alg, e.key.bits, e.key.curve), e.Offset)
		}
		t.Fatalf("found %d keys, want %d", len(got), len(want))
	}
	for i, w := range want {
		e := got[i]
		if e.Format != w.format || Label(e.key.alg, e.key.bits, e.key.curve) != w.label {
			t.Errorf("key %d = %s %s, want %s %s", i, e.Format, Label(e.key.alg, e.key.bits, e.key.curve), w.format, w.label)
		}
		if !bytes.Equal(data[e.Offset:e.End], e.Raw) {
			t.Errorf("key %d: Raw doesn't match its offsets", i)
		}
	}
	if !bytes.Equal(got[2].Raw, p384) {
		t.Error("the DER key's bytes should be exactly the key")
	}

	// Not an ELF file: nothing is searched here.
	if EmbeddedKeys(rsaPEM) != nil {
		t.Error("EmbeddedKeys should only look inside ELF files")
	}
}

// Keys across a window boundary, or inside the overlap, are found once, at the right offset.
func TestScanELFWindows(t *testing.T) {
	defer func(w, o int64) { elfWindow, elfOverlap = w, o }(elfWindow, elfOverlap)
	elfWindow, elfOverlap = 256<<10, 128<<10

	key := ecSEC1(t, elliptic.P256())
	data := elfOf(3)
	pad := func(to int64) {
		for int64(len(data)) < to {
			data = append(data, 0x90)
		}
	}
	var offsets []int64
	for _, at := range []int64{elfWindow - 40, 2*(elfWindow-elfOverlap) + 10, 700 << 10} {
		pad(at)
		offsets = append(offsets, int64(len(data)))
		data = append(data, key...)
	}
	pad(900 << 10)
	path := filepath.Join(t.TempDir(), "big.so")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ScanELF(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(offsets) {
		t.Fatalf("found %d keys, want %d", len(got), len(offsets))
	}
	for i, e := range got {
		if e.Offset != offsets[i] || !bytes.Equal(e.Raw, key) {
			t.Errorf("key %d at %d, want %d", i, e.Offset, offsets[i])
		}
	}
}

// Binaries, libraries and kernel modules are all searched, and a key that also ships as a file
// is one inventory row listing both.
func TestEmbeddedInventory(t *testing.T) {
	root := t.TempDir()
	shared := ecKey(t, elliptic.P256())
	sharedDER, _ := x509.MarshalECPrivateKey(shared)
	writeFile(t, root, "usr/bin/daemon", elfOf(3, sharedDER))
	writeFile(t, root, "etc/daemon/key.pem", pemOf("EC PRIVATE KEY", sharedDER))
	writeFile(t, root, "lib/modules/6.6.0/extra/drv.ko", elfOf(1, pkcs8DER(t, rsaKey(t, 1024))))
	writeFile(t, root, "usr/lib/libtest.so", elfOf(3)) // nothing in it

	findings, inv := collect(t, root)
	if len(findings) != 0 {
		t.Errorf("private keys get their findings from secrets, got %+v", findings)
	}
	row := rowFor(inv, "/usr/bin/daemon")
	if row == nil {
		t.Fatal("no row for the key embedded in /usr/bin/daemon")
	}
	if paths := row.G("paths").([]any); len(paths) != 2 {
		t.Errorf("the embedded and file copies should share a row, paths = %v", paths)
	}
	emb := row.G("embedded").([]any)
	if len(emb) != 1 {
		t.Fatalf("embedded = %v", emb)
	}
	at := emb[0].(*pyjson.Obj)
	daemon := elfBytes(t, root, "usr/bin/daemon")
	off, n := at.G("offset").(int64), at.G("length").(int64)
	sum := sha256.Sum256(sharedDER)
	if at.G("path") != "/usr/bin/daemon" || at.G("format") != "DER" || n != int64(len(sharedDER)) ||
		!bytes.Equal(daemon[off:off+n], sharedDER) || at.G("sha256") != hex.EncodeToString(sum[:]) {
		t.Errorf("embedded copy = %s", pyjson.Default(at))
	}
	mod := rowFor(inv, "/lib/modules/6.6.0/extra/drv.ko")
	if mod == nil || mod.G("label") != "RSA-1024" || mod.G("grade") != Broken {
		t.Errorf("key in a kernel module: %v", mod)
	}
	if rowFor(inv, "/etc/daemon/key.pem").G("known_test_key") != nil {
		t.Error("a key made here can't be a known test key")
	}
}

func elfBytes(t *testing.T, root, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A key on the known list is tagged as a library's test key and counted as test material.
func TestKnownTestKey(t *testing.T) {
	if len(knownKeys) < 20 {
		t.Fatalf("known key list has %d entries", len(knownKeys))
	}
	for id, source := range knownKeys {
		if source == "" || strings.Contains(source, "#") {
			t.Errorf("%s has source %q", id, source)
		}
	}
	root := t.TempDir()
	der := pkcs8DER(t, edKey(t))
	writeFile(t, root, "usr/lib/libfoo.so", elfOf(3, der))
	id, _ := EmbeddedKeys(elfOf(3, der))[0].key.id()
	knownKeys[id] = "Foo self-test key"
	defer delete(knownKeys, id)

	_, inv := collect(t, root)
	row := rowFor(inv, "/usr/lib/libfoo.so")
	if row == nil || row.G("known_test_key") != "Foo self-test key" || row.G("test_material") != true {
		t.Errorf("row = %v", row)
	}
}

// realELF lays out a small but well-formed ELF64: one PT_LOAD segment at 0x400000 covering the
// file, and, with sections, a .rodata holding the payload and a .shstrtab.
func realELF(t *testing.T, typ elf.Type, rodata []byte, sections bool) (file []byte, rodataOff int64) {
	t.Helper()
	const base, dataOff = 0x400000, 0x100
	names := []byte("\x00.rodata\x00.shstrtab\x00")
	strOff := dataOff + len(rodata)
	shOff := (strOff + len(names) + 7) &^ 7
	total := shOff
	if sections {
		total += 3 * 64
	}
	hdr := elf.Header64{Type: uint16(typ), Machine: uint16(elf.EM_X86_64), Version: 1, Phoff: 64,
		Ehsize: 64, Phentsize: 56, Phnum: 1, Shentsize: 64}
	copy(hdr.Ident[:], "\x7fELF\x02\x01\x01")
	if sections {
		hdr.Shoff, hdr.Shnum, hdr.Shstrndx = uint64(shOff), 3, 2
	}
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, hdr)
	binary.Write(&b, binary.LittleEndian, elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R),
		Vaddr: base, Paddr: base, Filesz: uint64(shOff), Memsz: uint64(shOff), Align: 0x1000})
	b.Write(make([]byte, dataOff-b.Len()))
	b.Write(rodata)
	b.Write(names)
	b.Write(make([]byte, shOff-b.Len()))
	if sections {
		for _, s := range []elf.Section64{
			{},
			{Name: 1, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addr: base + dataOff, Off: dataOff, Size: uint64(len(rodata)), Addralign: 16},
			{Name: 9, Type: uint32(elf.SHT_STRTAB), Off: uint64(strOff), Size: uint64(len(names)), Addralign: 1},
		} {
			binary.Write(&b, binary.LittleEndian, s)
		}
	}
	if b.Len() != total {
		t.Fatalf("laid out %d bytes, want %d", b.Len(), total)
	}
	return b.Bytes(), dataOff
}

// A key is placed in its section, in binaries and modules alike. Without section headers only
// the file offset is known.
func TestEmbeddedLocation(t *testing.T) {
	key := ecSEC1(t, elliptic.P256())
	rodata := append(append(make([]byte, 37), key...), make([]byte, 64)...)
	for _, tc := range []struct {
		name     string
		typ      elf.Type
		sections bool
		section  string
	}{
		{"library", elf.ET_DYN, true, ".rodata"},
		{"stripped of section headers", elf.ET_DYN, false, ""},
		{"kernel module", elf.ET_REL, true, ".rodata"},
	} {
		data, off := realELF(t, tc.typ, rodata, tc.sections)
		path := filepath.Join(t.TempDir(), "bin")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := ScanELF(path)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: found %d keys (%v)", tc.name, len(got), err)
		}
		w := got[0].Where
		if got[0].Offset != off+37 || w.Section != tc.section {
			t.Errorf("%s: offset %d, location %+v; want %d, %q", tc.name, got[0].Offset, w, off+37, tc.section)
		}
		if tc.section != "" && w.SectionOffset != 37 {
			t.Errorf("%s: section offset %d, want 37", tc.name, w.SectionOffset)
		}
	}
}

// Each path a key turns up at says what holds it there: a binary or library, a service account
// file, a PEM or DER file.
func TestFoundIn(t *testing.T) {
	root := t.TempDir()
	k := ecKey(t, elliptic.P256())
	der, _ := x509.MarshalECPrivateKey(k)
	pemKey := pemOf("EC PRIVATE KEY", der)
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	account, _ := json.Marshal(map[string]string{"type": "service_account", "private_key": string(pemKey)})
	other, _ := json.Marshal(map[string]string{"private_key": string(pemKey)})
	writeFile(t, root, "usr/bin/fwupdate", elfOf(3, der))
	writeFile(t, root, "usr/lib/libfw.so.1", elfOf(3, der))
	writeFile(t, root, "etc/keys/ec.key", pemKey)
	writeFile(t, root, "etc/app/service-account.json", account)
	writeFile(t, root, "etc/app/other.json", other)
	writeFile(t, root, "etc/der/ec.pub.der", pub)
	writeFile(t, root, "usr/bin/verifier", elfOf(3, pub))
	cert, _ := certDER(t, "device", &k.PublicKey, k, nil, false, x509.ECDSAWithSHA256)
	writeFile(t, root, "etc/ssl/certs/device.pem", pemOf("CERTIFICATE", cert))

	_, inv := collect(t, root)
	row := rowFor(inv, "/usr/bin/fwupdate")
	if row == nil {
		t.Fatal("no row for the key")
	}
	want := map[string]string{
		"/etc/app/other.json":           "JSON",
		"/etc/app/service-account.json": "Service account",
		"/etc/der/ec.pub.der":           "DER public key",
		"/etc/keys/ec.key":              "PEM private key",
		"/etc/ssl/certs/device.pem":     "PEM certificate",
		"/usr/bin/verifier":             "Binary",
		"/usr/bin/fwupdate":             "Binary",
		"/usr/lib/libfw.so.1":           "Library",
	}
	got := map[string]string{}
	var order []string
	for _, f := range row.G("found_in").([]any) {
		at := f.(*pyjson.Obj)
		var forms []string
		for _, x := range at.G("forms").([]any) {
			forms = append(forms, x.(string))
		}
		got[at.G("path").(string)] = strings.Join(forms, ",")
		order = append(order, at.G("path").(string))
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("found_in = %v, want %v", got, want)
	}
	if !sort.StringsAreSorted(order) {
		t.Errorf("found_in not by path: %v", order)
	}
	// Each binary copy says what it is: fwupdate and the library hold the private key, the
	// verifier only the public key.
	kinds := map[string]string{}
	for _, e := range row.G("embedded").([]any) {
		at := e.(*pyjson.Obj)
		kinds[at.G("path").(string)] = at.G("kind").(string)
	}
	if want := map[string]string{"/usr/bin/fwupdate": KindPrivate, "/usr/lib/libfw.so.1": KindPrivate,
		"/usr/bin/verifier": KindPublic}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("embedded kinds = %v, want %v", kinds, want)
	}
	// Each path says what the key is there.
	pathKinds := map[string]string{}
	for _, f := range row.G("found_in").([]any) {
		at := f.(*pyjson.Obj)
		var ks []string
		for _, x := range at.G("kinds").([]any) {
			ks = append(ks, x.(string))
		}
		pathKinds[at.G("path").(string)] = strings.Join(ks, ",")
	}
	if want := map[string]string{
		"/etc/app/other.json": KindPrivate, "/etc/app/service-account.json": KindPrivate, "/etc/der/ec.pub.der": KindPublic,
		"/etc/keys/ec.key": KindPrivate, "/etc/ssl/certs/device.pem": KindCert, "/usr/bin/fwupdate": KindPrivate,
		"/usr/bin/verifier": KindPublic, "/usr/lib/libfw.so.1": KindPrivate,
	}; !reflect.DeepEqual(pathKinds, want) {
		t.Errorf("found_in kinds = %v, want %v", pathKinds, want)
	}
	if p := row.G("certificate").(*pyjson.Obj).G("path"); p != "/etc/ssl/certs/device.pem" {
		t.Errorf("certificate path = %v", p)
	}
}
