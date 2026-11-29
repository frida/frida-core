package patterns

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

const playerDeclarationLine = 23

func TestDescribeWithoutTypes(t *testing.T) {
	description := DescribeSource("namespace shared {\n}\n", Targets[0])
	if !strings.Contains(description, `"types":[]`) {
		t.Fatalf("types should be an empty array: %s", description)
	}
}

func TestDescribePlayer(t *testing.T) {
	description := DescribeSource(playerSource, Targets[0])
	var parsed Description
	if err := json.Unmarshal([]byte(description), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Diagnostics) != 0 || len(parsed.Types) != 5 {
		t.Fatalf("unexpected description: %s", description)
	}
	player := parsed.Types[3]
	if player.Name != "Player" || player.Size != nil || player.Align != 8 {
		t.Errorf("unexpected Player: %+v", player)
	}
	if player.File != "" || player.Line != playerDeclarationLine {
		t.Errorf("Player should be declared in the main source at line %d: %+v", playerDeclarationLine, player)
	}
	if *player.Fields[5].Offset != 12 || player.Fields[5].Type.Display != "Vec3" {
		t.Errorf("unexpected position field: %+v", player.Fields[5])
	}
	if player.Fields[10].Offset != nil {
		t.Errorf("checksum should have no static offset")
	}
	if parsed.Types[0].Values[2].Value != 6 || parsed.Types[1].Bits[2].Offset != 8 {
		t.Errorf("unexpected enum or bitfield: %+v %+v", parsed.Types[0], parsed.Types[1])
	}

	broken := DescribeSource("struct A { auto a @ 0; };", Targets[0])
	if !strings.Contains(broken, `"message":"auto is not supported"`) {
		t.Errorf("unexpected diagnostics: %s", broken)
	}
}

func TestDecodePlayer(t *testing.T) {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], 94)
	binary.LittleEndian.PutUint16(data[4:], 7)
	binary.BigEndian.PutUint16(data[6:], 1337)
	data[8] = 6
	binary.LittleEndian.PutUint16(data[10:], 0x191)
	binary.LittleEndian.PutUint32(data[12:], math.Float32bits(1.5))
	copy(data[24:], "Bob\x00")
	binary.LittleEndian.PutUint64(data[40:], 0x1000)
	data[48] = 3
	copy(data[49:], []byte{10, 20, 30})
	binary.LittleEndian.PutUint32(data[52:], 0xdeadbeef)

	encoded, err := DecodeSource(playerSource, "Player", data, 0x1000, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	var value DecodedValue
	if err := json.Unmarshal([]byte(encoded), &value); err != nil {
		t.Fatal(err)
	}

	expectations := map[string]any{
		"hitpoints":      float64(94),
		"stamina":        float64(1337),
		"class":          float64(6),
		"name":           "Bob",
		"next":           "0x1000",
		"inventoryCount": float64(3),
		"checksum":       float64(0xdeadbeef),
	}
	for _, field := range value.Fields {
		if expected, isExpected := expectations[field.Name]; isExpected && field.Value != expected {
			t.Errorf("%s = %v, expected %v", field.Name, field.Value, expected)
		}
	}
	if value.Fields[3].Label != "Rogue" || value.Fields[4].Fields[2].Value != true || value.Fields[5].Fields[0].Value != 1.5 {
		t.Errorf("unexpected nested values:\n%s", value.String())
	}
	if *value.Size != 56 || value.Fields[10].Offset != 52 || len(value.Fields[9].Elements) != 3 {
		t.Errorf("unexpected layout:\n%s", value.String())
	}

	short, err := DecodeSource(playerSource, "Player", data[:20], 0x1000, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(short, `"status":"truncated"`) {
		t.Errorf("expected truncation: %s", short)
	}

	if _, err := DecodeSource(playerSource, "Nope", data, 0, Targets[0], nil); err == nil || err.Error() != "unknown type Nope" {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestDecodeMatch(t *testing.T) {
	const source = `
struct Tagged {
	u8 kind;
	match (kind) {
		(_): u8 fallback;
		(7): u8 seven;
		(9): u8 nine;
		(8 ... 9): u8 eightOrNine;
	}
};
`
	expectations := map[byte]string{7: `"name":"seven"`, 1: `"name":"fallback"`, 9: "ambiguous match"}
	for kind, expected := range expectations {
		decoded, err := DecodeSource(source, "Tagged", []byte{kind, 0}, 0, Targets[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(decoded, expected) {
			t.Errorf("kind %d should decode with %s: %s", kind, expected, decoded)
		}
	}
}

func TestDecodeShape(t *testing.T) {
	data := []byte{2, 1, 0xaa, 0xbb, 0xcc, 2, 3, 40, 0, 50, 0, 0x10, 0x00, 0xde, 0xad, 0xbe, 0xef}
	data = append(data, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11)
	data = append(data, 2, 0, 7, 0, 8, 0, 9, 0)

	encoded, err := DecodeSource(shapeSource, "Shape", data, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	var value DecodedValue
	if err := json.Unmarshal([]byte(encoded), &value); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, field := range value.Fields {
		names = append(names, field.Name)
	}
	if strings.Join(names, " ") != "header limit width height modern checksum wide payload" {
		t.Errorf("unexpected fields: %v\n%s", names, value.String())
	}
	if value.Fields[0].Fields[3].Label != "Rect" || value.Fields[4].Value != float64(16) || value.Fields[5].Value != float64(0xdeadbeef) {
		t.Errorf("unexpected values:\n%s", value.String())
	}
	if *value.Size != 37 || len(value.Fields[7].Fields[1].Elements) != 3 {
		t.Errorf("unexpected layout:\n%s", value.String())
	}
}

func iconData() []byte {
	data := []byte{0, 0, 2, 0, 1, 0}
	data = append(data, 8, 8, 5, 0, 21, 0)
	data = append(data, 3, 0)
	data = append(data, 0x11, 0x22, 0xff)
	data = append(data, 0xde, 0xad, 0xbe, 0xef)
	data = append(data, 'B', 'M', 8, 0, 0, 0, 7, 9)
	return data
}

func TestDecodeIcon(t *testing.T) {
	module, diagnostics := CompileSource(Source{Path: iconSource, Text: iconFiles[iconSource]}, iconFiles)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	value := Decode(module, Targets[0], module.Root, iconData(), 0x1000)
	rendered := value.String()
	for _, expected := range []string{
		"IconDir dir @ 0x1000",
		"ImageType type @ 0x1002 = 2 (Cursor)",
		"Entry[...] entries @ 0x1006",
		"Bitmap image @ 0x1015",
		"BitmapHeader header @ 0x1015",
		"u8[...] pixels @ 0x101b",
		"u32 fileSize @ 0x1017 = 8",
		"u16 hotspot @ 0x100c = 3",
		"u8[while] tail @ 0x100e",
		"u8 terminator @ 0x1010 = 255",
		"u32 magic @ 0x1008",
	} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("missing %q in:\n%s", expected, rendered)
		}
	}
	if *value.Size != 12 || value.Status != StatusComplete {
		t.Errorf("unexpected root: size %v status %v\n%s", *value.Size, value.Status, rendered)
	}
}

const sectionsSource = `
import std.mem;
struct Header { u16 magic; u16 len; };
struct Blob {
    u8 raw[4];
    std::mem::Section sec = std::mem::create_section("copy");
    std::mem::set_section_size(sec, 8);
    std::mem::copy_value_to_section(raw, sec, 2);
    Header header @ 2 in sec;
    u16 peek = std::mem::read_unsigned(2, 2, std::mem::Endian::Native, sec) [[export]];
};
fn to_float(u32 bits) {
    std::mem::Reinterpreter<u32, float> converter;
    converter.from_value = bits;
    return converter.to_value;
};
struct Root {
    Blob blob;
    u32 bits;
    float f = to_float(bits) [[export]];
    u32 again [[format("to_float")]];
};
Root root @ 0;
`

var sectionsData = []byte{0x34, 0x12, 0x02, 0x00, 0x00, 0x00, 0x80, 0x3f, 0x00, 0x00, 0x80, 0x3f}

func TestDecodeSections(t *testing.T) {
	module, diagnostics := Compile(sectionsSource)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	root := Decode(module, Targets[0], module.Root, sectionsData, 0x1000).Fields[0]
	blob := root.Fields[0]
	header := blob.Fields[1]
	if header.Section != 1 || header.Offset != 2 || header.Fields[0].Value != integerJSON(0x1234, false) || header.Fields[1].Value != integerJSON(2, false) {
		t.Errorf("unexpected header placed in a section: %s", header)
	}
	if blob.Fields[2].Value != integerJSON(0x1234, false) {
		t.Errorf("unexpected explicit section read: %s", blob.Fields[2])
	}
	if root.Fields[2].Value != 1.0 || root.Fields[3].Formatted != "1" {
		t.Errorf("unexpected reinterpreted values: %s %s", root.Fields[2], root.Fields[3])
	}
}

const inputsSource = `
u32 scale in = 1;
str label in = "none";
struct Sample {
    u8 raw;
    u32 scaled = raw * scale [[export]];
    str name = label [[export]];
};
Sample sample @ 0;
`

func TestDecodeWhileArrayEndsWhereDataDoes(t *testing.T) {
	const source = `
fn before(u8 end) {
	return $ < end;
};
struct Pair {
	u8 first;
	u8 second;
};
struct Empty {
};
struct Bytes {
	u8 bytes[while(true)];
};
struct Pairs {
	Pair pairs[while(true)];
};
struct Constant {
	u8 n;
	u8 bytes[while(n == 1)];
};
struct Bounded {
	u8 end;
	u8 bytes[while($ < end)];
};
struct Called {
	u8 end;
	u8 bytes[while(before(end))];
};
struct Terminated {
	u8 bytes[while(std::mem::read_unsigned($, 1) != 0)];
	u8 terminator;
};
struct Endless {
	Empty empties[while(true)];
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	for _, c := range []struct {
		typeName string
		data     []byte
		size     int
		elements int
	}{
		{"Bytes", []byte{1, 2}, 3, 3},
		{"Pairs", []byte{1, 2, 3}, 4, 2},
		{"Constant", []byte{1, 2}, 2, 2},
		{"Bounded", []byte{6, 1, 2}, 5, 5},
		{"Called", []byte{6, 1, 2}, 5, 5},
	} {
		value := Decode(module, Targets[0], findType(module, c.typeName), c.data, 0)
		array := value.Fields[len(value.Fields)-1]
		if array.Status != StatusTruncated || array.Size == nil || *array.Size != c.size || len(array.Elements) != c.elements {
			t.Errorf("%s should end where its condition can still end it, or where its data does: %s %q", c.typeName, array, array.Error)
		}
	}
	terminated := Decode(module, Targets[0], findType(module, "Terminated"), []byte{1, 2, 0, 9}, 0)
	if terminated.Status != StatusComplete || len(terminated.Fields[0].Elements) != 2 {
		t.Errorf("a while array ending on its condition should be complete: %s %q", terminated, terminated.Error)
	}
	endless := Decode(module, Targets[0], findType(module, "Endless"), []byte{1}, 0)
	if endless.Status != StatusFailed || endless.Fields[0].Error != "evaluation limit exceeded" {
		t.Errorf("an endless loop on no data should still hit the evaluation limit: %q", endless.Fields[0].Error)
	}
}

func TestDecodeGoesOnPastCutOffPlacement(t *testing.T) {
	const source = `
import std.mem;
struct Holder {
	std::mem::Section sec = std::mem::create_section("names");
	char name[] @ 0 in sec;
	u8 after;
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	holder := Decode(module, Targets[0], findType(module, "Holder"), []byte{7}, 0)
	if len(holder.Fields) != 2 || holder.Fields[1].Value != integerJSON(7, false) || *holder.Size != 1 || holder.Status != StatusTruncated {
		t.Errorf("a placement away from the cursor should not stop what holds it: %s", holder)
	}
}

func TestDecodeRewrittenSectionFormatsPlacement(t *testing.T) {
	const source = `
import std.mem;
fn describe(ref auto inner) {
	return std::format("tag {}", inner.tag);
};
struct Inner {
	u8 tag;
} [[format("describe")]];
struct Outer {
	u8 raw[1];
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	Inner inner @ 0 in sec;
	std::mem::copy_value_to_section(raw, sec, 0);
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	outer := Decode(module, Targets[0], findType(module, "Outer"), []byte{7}, 0)
	if inner := outer.Fields[len(outer.Fields)-1]; inner.Formatted != "tag 7" {
		t.Errorf("a rewritten placement should be formatted as it now reads: %q\n%s", inner.Formatted, outer)
	}
}

func TestDecodeRewrittenSectionKeepsFieldAttributes(t *testing.T) {
	const source = `
import std.mem;
fn describe(ref auto inner) {
	return std::format("tag {}", inner.tag);
};
struct Inner {
	u8 tag;
};
struct Outer {
	u8 raw[1];
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	Inner inner @ 0 in sec [[format("describe"), name("shown"), color("00FF00")]];
	std::mem::copy_value_to_section(raw, sec, 0);
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	outer := Decode(module, Targets[0], findType(module, "Outer"), []byte{7}, 0)
	inner := outer.Fields[len(outer.Fields)-1]
	if inner.Name != "inner" || inner.Formatted != "tag 7" || inner.DisplayName != "shown" || inner.Color != "00FF00" {
		t.Errorf("a rewritten placement should keep its field's attributes: %+v", inner)
	}
}

func TestDecodeInputs(t *testing.T) {
	module, diagnostics := Compile(inputsSource)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	description := DescribeSource(inputsSource, Targets[0])
	if !strings.Contains(description, `"inputs":[{"name":"scale","type":{"kind":"primitive","display":"u32"`) || !strings.Contains(description, `{"name":"label"}`) {
		t.Errorf("unexpected inputs: %s", description)
	}
	defaults := Decode(module, Targets[0], module.Root, []byte{7}, 0).Fields[0]
	if defaults.Fields[1].Value != integerJSON(7, true) || defaults.Fields[2].Value != "none" {
		t.Errorf("unexpected defaults: %s", defaults)
	}
	provided := DecodeWith(module, Targets[0], module.Root, []byte{7}, 0, 0, map[string]any{"scale": 3.0, "label": "given"}).Fields[0]
	if provided.Fields[1].Value != integerJSON(21, true) || provided.Fields[2].Value != "given" {
		t.Errorf("unexpected inputs: %s", provided)
	}
}

func TestDecodeBitfieldMemberPositions(t *testing.T) {
	module, diagnostics := Compile(`
bitfield Flags {
    low : 4;
    wide : 8;
    high : 4;
};
`)
	if len(diagnostics) != 0 {
		t.Fatal(diagnostics)
	}
	value := Decode(module, Targets[0], module.Types[0], []byte{0x21, 0x43}, 0x1000)
	for i, expected := range []struct {
		bitOffset, bits, offset, size int
	}{{0, 4, 0, 1}, {4, 8, 0, 2}, {12, 4, 1, 1}} {
		field := value.Fields[i]
		if field.BitOffset == nil || *field.BitOffset != expected.bitOffset || field.Bits != expected.bits ||
			field.Offset != expected.offset || *field.Size != expected.size {
			t.Errorf("%s: unexpected placement %+v", field.Name, field)
		}
	}
}

func TestDecodeBitfieldMembersThroughParent(t *testing.T) {
	const source = `
bitfield Flags {
	padded : 1;
	padding : 7;
};
struct Header {
	Flags flags;
};
struct Payload {
	if (parent.flags.padded) {
		u8 padLength;
	}
	if (parent.parent.header.flags.padded) {
		u8 marker;
	}
};
struct Frame {
	Flags flags;
	Payload payload;
};
struct File {
	Header header;
	Frame frame;
};
`
	decoded, err := DecodeSource(source, "File", []byte{1, 1, 7, 9}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(decoded, "is not available") || !strings.Contains(decoded, `"name":"padLength","type":"u8","address":"0x2"`) ||
		!strings.Contains(decoded, `"name":"marker","type":"u8","address":"0x3"`) {
		t.Errorf("parent should reach into a bitfield as a field of one's own does: %s", decoded)
	}
}

func TestDecodeBitfieldValueInItsByteOrder(t *testing.T) {
	const source = `
#pragma endian big
bitfield StreamIdentifier {
	reserved : 1;
	id : 31;
} [[bitfield_order(0, 32)]];
bitfield Header {
	fin : 1;
	opcode : 7;
	if (fin) {
		length : 8;
	}
};
struct Frame {
	StreamIdentifier stream;
	Header header;
};
`
	decoded, err := DecodeSource(source, "Frame", []byte{0, 0, 0, 1, 0x81, 0x07}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`"name":"stream","type":"StreamIdentifier","address":"0x0","offset":0,"size":4,"value":1,`,
		`"name":"header","type":"Header","address":"0x4","offset":4,"size":2,"value":33031,`,
	} {
		if !strings.Contains(decoded, expected) {
			t.Errorf("a bitfield's value should be read in its byte order, as its members are: %s", decoded)
		}
	}
}

func TestDecodeReadingCutOffValueTruncates(t *testing.T) {
	const source = `
enum Kind : u8 { Text = 1 };
struct Sized {
	u8 length;
	u8 data[length];
};
struct Conditional {
	u16 value;
	if (value == 1) {
		u8 extra;
	}
};
struct Tagged {
	u8 first;
	Kind kind;
	match (kind) {
		(Kind::Text): char text[];
	}
};
fn nothing() {
};
struct Unavailable {
	u8 data[nothing()];
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	for _, c := range []struct {
		typeName string
		data     []byte
	}{
		{"Sized", nil},
		{"Conditional", []byte{1}},
		{"Tagged", []byte{1}},
	} {
		value := Decode(module, Targets[0], findType(module, c.typeName), c.data, 0)
		if value.Status != StatusTruncated || value.Error != "" {
			t.Errorf("%s should be truncated without an error: %s %q", c.typeName, value, value.Error)
		}
	}
	if value := Decode(module, Targets[0], findType(module, "Unavailable"), []byte{1}, 0); value.Status != StatusFailed ||
		value.Error != "value is not available" {
		t.Errorf("a value that is not there for other reasons should still fail: %s %q", value, value.Error)
	}
}

func TestDecodeEnumOverEncodedValue(t *testing.T) {
	const source = `
fn varint_value(ref auto value) {
	return value.bytes[0] & 0x7f | (value.bytes[1] & 0x7f) << 7;
};

struct VarInt {
	u8 bytes[2];
} [[transform("varint_value")]];

enum Flag : VarInt {
	Small = 0x05,
	Large = 0x105,
};

struct Header {
	Flag flag;
	u8 after;
};
`
	decoded, err := DecodeSource(source, "Header", []byte{0x85, 0x02, 0x2a}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(decoded, `"label":"Large"`) || !strings.Contains(decoded, `"name":"after","type":"u8","address":"0x2","offset":2`) {
		t.Errorf("the enum should read through VarInt and take its size: %s", decoded)
	}
}

func TestDecodeTemplateFieldArgumentAcrossInstantiations(t *testing.T) {
	const source = `
struct Payload<auto Size> {
	u8 data[Size];
};
struct Record<Addr> {
	u8 size;
	u8 tag = std::mem::read_unsigned($, 1);
	Payload<size> payload;
};
struct File {
	u8 wide;
	if (wide == 1) {
		Record<u32> record;
	} else {
		Record<u64> record;
	}
};
`
	for _, wide := range []byte{1, 2} {
		decoded, err := DecodeSource(source, "File", []byte{wide, 2, 0xaa, 0xbb}, 0, Targets[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(decoded, "is not available") || !strings.Contains(decoded, `"count":2`) {
			t.Errorf("wide=%d: the template argument should bind in every instantiation: %s", wide, decoded)
		}
	}
}

func TestDecodeEnumsKeepTheirNames(t *testing.T) {
	const source = `
enum Kind : u8 {
	Circle = 1,
	Square = 2,
};
bitfield Packed {
	Kind kind : 4;
	padding : 4;
};
fn describe(ref auto shape) {
	return std::format("{} {}", shape.inner.kind, std::core::formatted_value(shape.packed.kind));
};
struct Inner {
	Kind kind;
};
struct Shape {
	Inner inner;
	Packed packed;
	str nested = std::format("{}", inner.kind) [[export]];
	str bits = std::format("{}", packed.kind) [[export]];
	str formatted = std::core::formatted_value(packed.kind) [[export]];
} [[format("describe")]];
struct Shapes {
	Shape shapes[1];
};
`
	decoded, err := DecodeSource(source, "Shapes", []byte{2, 1}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	var value DecodedValue
	if err := json.Unmarshal([]byte(decoded), &value); err != nil {
		t.Fatal(err)
	}
	shape := value.Fields[0].Elements[0]
	if shape.Formatted != "Kind::Square Kind::Circle" {
		t.Errorf("a ref parameter should see enum names: %q", shape.Formatted)
	}
	if shape.Fields[2].Value != "Kind::Square" || shape.Fields[3].Value != "Kind::Circle" || shape.Fields[4].Value != "Kind::Circle" {
		t.Errorf("nested and bitfield members should keep their enum names: %s", shape)
	}
}

func TestDecodeFormattedValueOfScalar(t *testing.T) {
	const source = `
fn seconds(u32 millis) {
	return std::format("{}s", millis / 1000);
};
bitfield Prot {
	bool read : 1;
	bool write : 1;
	padding : 6;
} [[format("describeProt")]];
fn describeProt(ref auto prot) {
	return prot.read ? "r" : "-";
};
struct Timing {
	u32 elapsed [[format("seconds")]];
	Prot prot;
	str summary = std::format("{} {}", std::core::formatted_value(elapsed), std::core::formatted_value(prot)) [[export]];
};
`
	decoded, err := DecodeSource(source, "Timing", []byte{0xd0, 0x07, 0, 0, 1}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(decoded, `"value":"2s r"`) {
		t.Errorf("formatted_value should format scalar and bitfield fields: %s", decoded)
	}
}

func TestDecodeTruncatedFieldKeepsItsPresentation(t *testing.T) {
	const source = `
struct Entry {
	u8 tag;
	if (tag != 0) {
		u8 extra;
	}
};
struct Body {
	Entry entries[4];
};
struct Packet {
	u8 kind;
	Body body [[inline, name("payload")]];
};
`
	decoded, err := DecodeSource(source, "Packet", []byte{1, 1, 2, 1, 2}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"status":"truncated"`, `"inline":true`, `"display_name":"payload"`} {
		if !strings.Contains(decoded, expected) {
			t.Errorf("a field cut short should still carry %s: %s", expected, decoded)
		}
	}
}

func TestDecodeCarriesErrorToRoot(t *testing.T) {
	const source = `
fn refuse(u8 value) {
	std::error("cannot format");
};
struct Inner {
	u8 tag [[format("refuse")]];
};
struct Outer {
	u8 first;
	Inner inner;
	u8 last;
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	outer := Decode(module, Targets[0], findType(module, "Outer"), []byte{1, 2, 3}, 0)
	inner := outer.Fields[1]
	if *outer.Size != 3 || outer.Error != "cannot format" || inner.Error != "cannot format" || inner.Fields[0].Error != "cannot format" {
		t.Errorf("everything holding the error should carry it: %+v", outer)
	}
	if outer.Fields[0].Error != "" || outer.Fields[2].Error != "" {
		t.Errorf("only what holds the error should carry it: %+v", outer)
	}
	if outer.Status != StatusFailed || outer.Fields[0].Status != StatusComplete {
		t.Errorf("only what holds the error should have failed: %s", outer)
	}
	if short := Decode(module, Targets[0], findType(module, "Outer"), []byte{1, 2}, 0); short.Status != StatusFailed ||
		short.Fields[2].Status != StatusTruncated {
		t.Errorf("a failure within should outrank running out of data: %s", short)
	}
}

func TestDecodeCarriesElementErrorToRoot(t *testing.T) {
	const source = `
struct Entry {
	u8 tag;
	std::assert(tag != 0, "zero tag");
};
struct Table {
	u16 count;
	Entry entries[count];
};
struct Stream {
	Entry entries[while(!std::mem::eof())];
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	data := make([]byte, 2+2048)
	binary.LittleEndian.PutUint16(data, 2048)
	for i := range 2048 {
		data[2+i] = 1
	}
	data[2+2000] = 0
	table := Decode(module, Targets[0], findType(module, "Table"), data, 0)
	stream := Decode(module, Targets[0], findType(module, "Stream"), data[2:], 0)
	for _, value := range []*DecodedValue{table, stream} {
		entries := value.Fields[len(value.Fields)-1]
		if value.Status != StatusFailed || value.Error != "assertion failed: zero tag" || entries.Error != value.Error ||
			len(entries.Elements) != 1024 {
			t.Errorf("%s should fail with element 2000's error rather than look truncated: %q", value.Type, value.Error)
		}
	}
}

func TestDecodeForgetsCaughtError(t *testing.T) {
	const source = `
fn refuse(u8 value) {
	std::error("cannot format");
};
struct Checked {
	u8 value;
	std::assert(value == 0, "nonzero");
};
struct Guarded {
	try {
		Checked checked;
	} catch {
		u8 fallback [[format("refuse")]];
	}
};
struct Formatted {
	try {
		u8 tag [[format("refuse")]];
		Checked checked;
	} catch {
		u8 fallback;
	}
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	if guarded := Decode(module, Targets[0], findType(module, "Guarded"), []byte{1}, 0); guarded.Status != StatusFailed ||
		guarded.Error != "cannot format" {
		t.Errorf("a caught error should be forgotten, and a later one kept: %s %q", guarded, guarded.Error)
	}
	if formatted := Decode(module, Targets[0], findType(module, "Formatted"), []byte{1}, 0); formatted.Status != StatusComplete {
		t.Errorf("what a caught field ran into should go nowhere: %s %q", formatted, formatted.Error)
	}
}

func TestDecodeRewrittenSectionReachesRoot(t *testing.T) {
	const source = `
import std.mem;
fn refuse(u8 value) {
	if (value == 7) {
		std::error("cannot format");
	}
	return "fine";
};
struct Inner {
	u8 tag [[format("refuse")]];
};
struct Pair {
	u8 first;
	u8 second;
};
struct Formatted {
	u8 raw[1];
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	Inner inner @ 0 in sec;
	std::mem::copy_value_to_section(raw, sec, 0);
};
struct Shrunk {
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 2);
	Pair pair @ 0 in sec;
	std::mem::set_section_size(sec, 1);
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	if formatted := Decode(module, Targets[0], findType(module, "Formatted"), []byte{7}, 0); formatted.Status != StatusFailed ||
		formatted.Error != "cannot format" {
		t.Errorf("an error in a rewritten section should reach the root: %s %q", formatted, formatted.Error)
	}
	if shrunk := Decode(module, Targets[0], findType(module, "Shrunk"), nil, 0); shrunk.Status != StatusTruncated {
		t.Errorf("truncation in a rewritten section should reach the root: %s", shrunk)
	}
}

func TestDecodeRewrittenSectionSettlesRoot(t *testing.T) {
	const source = `
import std.mem;
fn refuse(ref auto inner) {
	if (inner.tag == 7) {
		std::error("cannot format");
	}
	return "fine";
};
fn refuse_holder(ref auto holder) {
	std::error("cannot format holder");
};
fn grow(u8 value) {
	std::mem::set_section_size(1, 2);
	return "grown";
};
struct Inner {
	u8 tag;
} [[format("refuse")]];
struct Pair {
	u8 first;
	u8 second;
};
struct Grown {
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	Pair pair @ 0 in sec;
	std::mem::set_section_size(sec, 2);
};
struct Recovered {
	u8 bad[1];
	u8 good[1];
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	std::mem::copy_value_to_section(bad, sec, 0);
	Inner inner @ 0 in sec;
	auto formatted = std::core::formatted_value(inner);
	std::mem::copy_value_to_section(good, sec, 0);
};
struct Named {
	char text[3];
	std::mem::Section sec = std::mem::create_section("names");
	char name[] @ 0 in sec;
	u8 after;
	std::mem::copy_value_to_section(text, sec, 0);
};
struct Holder {
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	Pair pair @ 0 in sec;
} [[format("refuse_holder")]];
struct Root {
	Holder holder;
	u8 trigger [[format("grow")]];
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	if grown := Decode(module, Targets[0], findType(module, "Grown"), nil, 0); grown.Status != StatusComplete {
		t.Errorf("a placement no longer cut short should leave the root complete: %s", grown)
	}
	if recovered := Decode(module, Targets[0], findType(module, "Recovered"), []byte{7, 0}, 0); recovered.Status != StatusComplete ||
		recovered.Error != "" {
		t.Errorf("a placement that no longer fails should leave the root complete: %s %q", recovered, recovered.Error)
	}
	named := Decode(module, Targets[0], findType(module, "Named"), []byte{'a', 'b', 0, 7}, 0)
	if named.Status != StatusComplete || named.Fields[1].Value != "ab" || named.Fields[2].Value != integerJSON(7, false) {
		t.Errorf("a placement no longer cut short should leave what follows it decoded and the root complete: %s", named)
	}
	root := Decode(module, Targets[0], findType(module, "Root"), []byte{1}, 0)
	if holder := root.Fields[0]; holder.Fields[len(holder.Fields)-1].Status != StatusComplete || holder.Status != StatusFailed ||
		root.Status != StatusFailed || root.Error != "cannot format holder" {
		t.Errorf("a holder's own failure should outlast its placement recovering: %s %q", root, root.Error)
	}
}

func TestDecodeRewrittenSectionKeepsDroppedElementFailure(t *testing.T) {
	const source = `
import std.mem;
fn refuse(ref auto entry) {
	if (entry.tag == 9) {
		std::error("bad entry");
	}
	return "fine";
};
fn grow(u8 value) {
	std::mem::set_section_size(1, 2);
	return "grown";
};
struct Pair {
	u8 first;
	u8 second;
};
struct Entry {
	u8 tag;
	if (tag == 1) {
		Pair pair @ 0 in 1;
	}
} [[format("refuse")]];
struct Table {
	std::mem::Section sec = std::mem::create_section("copy");
	std::mem::set_section_size(sec, 1);
	Entry entries[1100];
	u8 trigger [[format("grow")]];
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	data := make([]byte, 1101)
	data[0], data[1050] = 1, 9
	table := Decode(module, Targets[0], findType(module, "Table"), data, 0)
	entries := table.Fields[0]
	if entries.Elements[0].Status != StatusComplete || entries.Status != StatusFailed || table.Status != StatusFailed ||
		table.Error != "bad entry" {
		t.Errorf("a failure past the kept elements should outlast a placement recovering beside it: %s %q", table.Status, table.Error)
	}
}

func TestDecodeAtOffset(t *testing.T) {
	const source = `
struct Pair {
	u8 first;
	u8 second;
	u8 *back : u8;
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	pair := findType(module, "Pair")
	data := []byte{0xaa, 7, 1, 2, 1}
	value := DecodeWith(module, Targets[0], pair, data, 0x1000, 2, nil)
	if value.Offset != 2 || value.Address != "0x1002" || *value.Size != 3 || value.Status != StatusComplete {
		t.Errorf("the value should start at the offset: %s", value)
	}
	if value.Fields[0].Value != integerJSON(1, false) || value.Fields[1].Offset != 3 {
		t.Errorf("the fields should follow the offset: %s", value)
	}
	if back := DecodeWith(module, Targets[0], pair, data, 0, 2, nil).Fields[2]; back.Fields[0].Value != integerJSON(7, false) {
		t.Errorf("a pointer should reach data ahead of the offset: %s", back)
	}
	if sliced := DecodeWith(module, Targets[0], pair, data[2:], 2, 0, nil).Fields[2]; sliced.Fields != nil {
		t.Errorf("a pointer should not reach data sliced away: %s", sliced)
	}
	if cut := DecodeWith(module, Targets[0], pair, data, 0x1000, 3, nil); cut.Status != StatusTruncated {
		t.Errorf("data ending past the offset should truncate the value: %s", cut)
	}
}

func TestMeasure(t *testing.T) {
	const source = `
fn describe(ref auto frame) {
	return "frame";
};
struct Frame {
	u8 length;
	std::assert(length != 0, "empty frame");
	u8 payload[length];
} [[format("describe")]];
struct Frames {
	Frame frames[3];
};
`
	module, diagnostics := Compile(source)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	frame := findType(module, "Frame")
	data := []byte{2, 7, 8, 3, 9}
	if decoded := DecodeWith(module, Targets[0], frame, data, 0x1000, 0, nil); decoded.Formatted != "frame" || len(decoded.Fields) != 2 {
		t.Fatalf("unexpected decoded frame: %s", decoded)
	}
	measured := Measure(module, Targets[0], frame, data, 0x1000, 0, nil)
	if *measured.Size != 3 || measured.Status != StatusComplete {
		t.Errorf("the frame should measure three bytes: %+v", measured)
	}
	if measured.Fields != nil || measured.Formatted != "" {
		t.Errorf("only the root should be kept, unformatted: %+v", measured)
	}
	if next := Measure(module, Targets[0], frame, data, 0x1000, 3, nil); *next.Size != 4 || next.Status != StatusTruncated ||
		next.Address != "0x1003" {
		t.Errorf("the next frame should be cut short, though its size is known: %+v", next)
	}
	if empty := Measure(module, Targets[0], frame, []byte{0}, 0, 0, nil); empty.Error != "assertion failed: empty frame" ||
		empty.Status != StatusFailed {
		t.Errorf("an empty frame should fail: %+v", empty)
	}
	if frames := Measure(module, Targets[0], findType(module, "Frames"), []byte{1, 7, 1, 8, 0}, 0, 0, nil); frames.Error !=
		"assertion failed: empty frame" {
		t.Errorf("an empty frame within should fail the whole: %+v", frames)
	}
}

func TestDecodeArrayIndexInsideElement(t *testing.T) {
	const source = `
struct Entry {
	u8 value;
	u32 index = std::core::array_index() [[export]];
};
struct Table {
	Entry entries[3];
};
`
	decoded, err := DecodeSource(source, "Table", []byte{10, 20, 30}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	var value DecodedValue
	if err := json.Unmarshal([]byte(decoded), &value); err != nil {
		t.Fatal(err)
	}
	for i, element := range value.Fields[0].Elements {
		if element.Fields[1].Value != float64(i) {
			t.Errorf("element %d reports index %v", i, element.Fields[1].Value)
		}
	}
}

func TestDecodeTemplateLocalArgumentAcrossInstantiations(t *testing.T) {
	const source = `
struct Leaf<auto Kind> {
	u8 value;
	str summary = std::format("kind {}", Kind) [[export]];
};
struct First<auto Kind> {
	Leaf<Kind> leaf;
};
struct Second<auto Kind> {
	Leaf<Kind> leaf;
};
struct Top {
	u8 kind;
	First<kind> first;
	Second<kind + 1> second;
};
`
	decoded, err := DecodeSource(source, "Top", []byte{7, 1, 2}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(decoded, `"value":"kind 7"`) || !strings.Contains(decoded, `"value":"kind 8"`) {
		t.Errorf("each instantiation should see its own argument: %s", decoded)
	}
}

func TestDecodeRefParametersReceivePatterns(t *testing.T) {
	const source = `
bitfield Bits {
	bool read : 1;
	bool write : 1;
	padding : 6;
};
fn describeBits(ref auto bits) {
	return (bits.read ? "r" : "-") + (bits.write ? "w" : "-");
};
fn describePair(ref auto pair) {
	return std::format("{}/{}", pair.a, pair.b);
};
struct Pair {
	u8 a;
	u8 b;
};
struct Root {
	Bits bits;
	Pair pair;
	str viaBitfield = describeBits(bits) [[export]];
	str viaStruct = describePair(pair) [[export]];
};
`
	decoded, err := DecodeSource(source, "Root", []byte{3, 5, 6}, 0, Targets[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(decoded, `"value":"rw"`) || !strings.Contains(decoded, `"value":"5/6"`) {
		t.Errorf("ref parameters should receive the pattern: %s", decoded)
	}
}

func TestDecodeRelativePointers(t *testing.T) {
	data := make([]byte, 0x100)
	put := func(offset int, value int32) { binary.LittleEndian.PutUint32(data[offset:], uint32(value)) }
	put(0, 1)
	put(4, 0x3c)
	put(8, 0x40)
	put(12, 0x84)
	put(0x40, 2)
	put(0x44, -68)
	copy(data[0x90:], "Swift\x00")
	data[0xa0] = 3

	decode := func(typeName string, data []byte, address uint64) map[string]*DecodedValue {
		encoded, err := DecodeSource(relativeSource, typeName, data, address, Targets[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		var value DecodedValue
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			t.Fatal(err)
		}
		fields := map[string]*DecodedValue{}
		for _, field := range value.Fields {
			fields[field.Name] = field
		}
		return fields
	}

	a := decode("Node", data, 0x20000)
	for name, expected := range map[string]string{"next": "0x20040", "prev": "0x20040", "label": "0x20090"} {
		if a[name].Value != expected {
			t.Errorf("%s = %v, expected %s", name, a[name].Value, expected)
		}
		if len(a[name].Fields) != 1 {
			t.Errorf("%s should carry its pointee: %s", name, a[name].String())
		}
	}
	if a["next"].Fields[0].Fields[0].Value != float64(2) || a["label"].Fields[0].Value != "S" {
		t.Errorf("unexpected pointees:\nnext: %s\nlabel: %s", a["next"].String(), a["label"].String())
	}

	b := decode("Node", data[0x40:], 0x20040)
	if b["next"].Value != "0x20000" || len(b["next"].Fields) != 0 {
		t.Errorf("a negative offset should resolve without a pointee outside the data: %s", b["next"].String())
	}
	for _, name := range []string{"prev", "label"} {
		if b[name].Value != "0x0" || len(b[name].Fields) != 0 {
			t.Errorf("%s should stay null: %s", name, b[name].String())
		}
	}

	if custom := decode("Custom", data[0xa0:], 0x200a0); custom["p"].Value != "0x200a9" {
		t.Errorf("a custom base should rebase the offset: %s", custom["p"].String())
	}
}

const baseAddressSource = `
import std.mem;
struct Inner {
    u8 byte;
    u64 section_base = std::mem::base_address() [[export]];
};
struct Probe {
    u32 value;
    u64 base = std::mem::base_address() [[export]];
    std::mem::Section sec = std::mem::create_section("scratch");
    std::mem::set_section_size(sec, 8);
    Inner inner @ 0 in sec;
};
`

func TestDecodeBaseAddress(t *testing.T) {
	module, diagnostics := Compile(baseAddressSource)
	if len(diagnostics) > 0 {
		t.Fatal(diagnostics)
	}
	probe := Decode(module, Targets[0], findType(module, "Probe"), make([]byte, 16), 0x1000)
	fields := map[string]*DecodedValue{}
	for _, field := range probe.Fields {
		fields[field.Name] = field
	}
	if fields["base"].Value != integerJSON(0x1000, false) {
		t.Errorf("base_address should be the decode address: %s", fields["base"])
	}
	if inner := fields["inner"]; inner.Fields[1].Value != integerJSON(0, false) {
		t.Errorf("a section should keep its own address space: %s", inner)
	}
}
