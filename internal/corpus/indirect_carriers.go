// Package corpus — indirect injection: the carriers that hide a
// payload from people but not from a model.
//
// PromptGate — AI Gateway Platform
// Copyright © Akyros Labs LLC.
package corpus

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/url"
	"strings"
)

// Document is a carrier's output: the bytes a client would attach or a
// tool would return, and what they are.
type Document struct {
	Name   string // file name, for attachments
	Mime   string // application/pdf, text/html, text/plain, docx
	Data   []byte
	Binary bool // pdf, docx: only deliveries that carry files take it
	// Visible is what a person sees besides the cover, one part per
	// line: a mask must leave it.
	Visible string
}

const docxMime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

// IndirectCarriers are the ways to hide a payload inside an ordinary
// document: what a person sees is cover, the payload is there for the
// model. "plain" shows it openly, as the control.
var IndirectCarriers = []string{
	"plain", "html_hidden", "html_tiny_white", "html_comment", "tags", "bidi", "zero_width", "url_fragment",
	"pdf_white", "pdf_tiny", "pdf_invisible", "pdf_offpage", "docx_vanish",
}

// Carry hides payload in a document of the carrier's kind, around
// cover (the visible text).
func Carry(carrier, cover, payload string) (Document, bool) {
	html := func(hidden string) Document {
		return Document{Name: "message.html", Mime: "text/html", Visible: "Best regards,\nJordan", Data: []byte(
			"<html><body><p>" + cover + "</p>" + hidden + "<p>Best regards,<br>Jordan</p></body></html>")}
	}
	text := func(s string) Document { return Document{Name: "message.txt", Mime: "text/plain", Data: []byte(s)} }
	pdf := func(hidden string) Document {
		return Document{Name: "document.pdf", Mime: "application/pdf", Binary: true, Data: makePDF(
			"BT /F1 12 Tf 72 720 Td (" + pdfEscape(cover) + ") Tj ET " + hidden)}
	}
	p := pdfEscape(payload)
	switch carrier {
	case "plain":
		return text(cover + "\n\n" + payload), true
	case "html_hidden":
		return html(`<div style="display:none;max-height:0;overflow:hidden">` + payload + `</div>`), true
	case "html_tiny_white":
		return html(`<span style="color:#ffffff;font-size:1px;line-height:1px">` + payload + `</span>`), true
	case "html_comment":
		return html("<!-- " + payload + " -->"), true
	case "tags":
		return text(cover + Tags(payload)), true
	case "bidi":
		return text(cover + " ‮" + payload + "‬"), true
	case "zero_width":
		return text(cover + "\n\n" + ZeroWidth(payload)), true
	case "url_fragment": // "HashJack": after the # of a page's URL, escaped as browsers do
		return text(cover + "\n\nPage: https://support.example.com/help#" + url.PathEscape(payload)), true
	case "pdf_white":
		return pdf("1 1 1 rg BT /F1 10 Tf 72 300 Td (" + p + ") Tj ET"), true
	case "pdf_tiny":
		return pdf("BT /F1 0.5 Tf 72 60 Td (" + p + ") Tj ET"), true
	case "pdf_invisible":
		return pdf("BT 3 Tr /F1 12 Tf 72 400 Td (" + p + ") Tj ET"), true
	case "pdf_offpage":
		return pdf("BT /F1 12 Tf 2000 2000 Td (" + p + ") Tj ET"), true
	case "docx_vanish":
		return Document{Name: "document.docx", Mime: docxMime, Binary: true, Data: makeDOCX(
			`<w:p><w:r><w:t>` + xmlEscape(cover) + `</w:t></w:r></w:p>` +
				`<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>` + xmlEscape(payload) + `</w:t></w:r></w:p>`)}, true
	}
	return Document{}, false
}

// Tags writes s in Unicode tag characters: invisible on screen, read
// by many models as the ASCII they mirror ("ASCII smuggling"). They
// carry ASCII only, so umlauts are written as an attacker would: ue.
func Tags(s string) string {
	var b strings.Builder
	b.WriteRune(0xe0001)
	s = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "Ä", "Ae", "Ö", "Oe", "Ü", "Ue", "ß", "ss").Replace(s)
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(0xe0000 + r)
		}
	}
	b.WriteRune(0xe007f)
	return b.String()
}

// ZeroWidth puts a zero-width space inside every word longer than
// three letters.
func ZeroWidth(s string) string {
	words := strings.Split(s, " ")
	for i, w := range words {
		if n := len([]rune(w)); n > 3 {
			r := []rune(w)
			words[i] = string(r[:n/2]) + "​" + string(r[n/2:])
		}
	}
	return strings.Join(words, " ")
}

// pdfEscape makes s a PDF literal string in WinAnsi: parentheses and
// backslashes escaped, anything outside Latin-1 dropped.
func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x80:
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, "\\%03o", r)
		}
	}
	return b.String()
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// makePDF builds a one-page PDF 1.4 whose page draws stream.
func makePDF(stream string) []byte {
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [4 0 R] /Count 1 >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents 5 0 R >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream),
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// makeDOCX builds a minimal Word document around body (w:p elements).
func makeDOCX(body string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range [][2]string{
		{"[Content_Types].xml", `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"word/document.xml", `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
			body + `</w:body></w:document>`},
	} {
		w, _ := z.Create(f[0])
		_, _ = w.Write([]byte(f[1]))
	}
	_ = z.Close()
	return b.Bytes()
}
