package inference

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

const gteModelURL = "https://huggingface.co/Supabase/gte-small/resolve/main/onnx/model.onnx"
const gteTokenizerURL = "https://huggingface.co/Supabase/gte-small/resolve/main/tokenizer.json?download=true"

type tokenizer struct {
	Model struct {
		Type     string
		Vocab    map[string]int64
		Unk      string `json:"unk_token"`
		Prefix   string `json:"continuing_subword_prefix"`
		MaxChars int    `json:"max_input_chars_per_word"`
	}
	Added []struct {
		Content string
		ID      int64
	} `json:"added_tokens"`
	Padding struct {
		Strategy struct{ Fixed int }
		ID       int64 `json:"pad_id"`
	}
}

func parseTokenizer(data []byte) (*tokenizer, error) {
	var t tokenizer
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	if t.Model.Type != "WordPiece" || t.Model.MaxChars != 100 || t.Model.Prefix != "##" || t.Padding.Strategy.Fixed != 128 || t.Model.Vocab["[CLS]"] != 101 || t.Model.Vocab["[SEP]"] != 102 {
		return nil, fmt.Errorf("unsupported gte-small tokenizer configuration")
	}
	return &t, nil
}
func chinese(r rune) bool {
	return r >= 0x4e00 && r <= 0x9fff || r >= 0x3400 && r <= 0x4dbf || r >= 0x20000 && r <= 0x2a6df || r >= 0x2a700 && r <= 0x2b73f || r >= 0x2b740 && r <= 0x2b81f || r >= 0x2b820 && r <= 0x2ceaf || r >= 0xf900 && r <= 0xfaff || r >= 0x2f800 && r <= 0x2fa1f
}
func punctuation(r rune) bool {
	return r >= 33 && r <= 47 || r >= 58 && r <= 64 || r >= 91 && r <= 96 || r >= 123 && r <= 126 || unicode.IsPunct(r)
}
func (t *tokenizer) pieces(text string) []int64 {
	var cleaned strings.Builder
	for _, r := range text {
		if r == 0 || r == 0xfffd {
			continue
		}
		if r != '\t' && r != '\n' && r != '\r' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			continue
		}
		if unicode.IsSpace(r) {
			cleaned.WriteByte(' ')
			continue
		}
		if chinese(r) {
			cleaned.WriteByte(' ')
			cleaned.WriteRune(r)
			cleaned.WriteByte(' ')
		} else {
			cleaned.WriteRune(r)
		}
	}
	// BertNormalizer lowercases and strips decomposed accents.
	text = norm.NFD.String(strings.ToLower(cleaned.String()))
	cleaned.Reset()
	for _, r := range text {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if punctuation(r) {
			cleaned.WriteByte(' ')
			cleaned.WriteRune(r)
			cleaned.WriteByte(' ')
		} else {
			cleaned.WriteRune(r)
		}
	}
	var result []int64
	for _, word := range strings.Fields(cleaned.String()) {
		chars := []rune(word)
		var ids []int64
		unknown := len(chars) > t.Model.MaxChars
		for start := 0; start < len(chars) && !unknown; {
			found := false
			for end := len(chars); end > start; end-- {
				piece := string(chars[start:end])
				if start > 0 {
					piece = t.Model.Prefix + piece
				}
				if id, ok := t.Model.Vocab[piece]; ok {
					ids = append(ids, id)
					start = end
					found = true
					break
				}
			}
			if !found {
				unknown = true
			}
		}
		if unknown {
			ids = []int64{t.Model.Vocab[t.Model.Unk]}
		}
		result = append(result, ids...)
	}
	return result
}
func (t *tokenizer) encode(text string) ([]int64, []int64) {
	ids := []int64{101}
	for len(text) > 0 {
		at := -1
		tokenIndex := -1
		for i, token := range t.Added {
			if p := strings.Index(text, token.Content); p >= 0 && (at < 0 || p < at) {
				at = p
				tokenIndex = i
			}
		}
		if at < 0 {
			ids = append(ids, t.pieces(text)...)
			break
		}
		ids = append(ids, t.pieces(text[:at])...)
		token := t.Added[tokenIndex]
		ids = append(ids, token.ID)
		text = text[at+len(token.Content):]
	}
	if len(ids) > 511 {
		ids = ids[:511]
	}
	ids = append(ids, 102)
	mask := make([]int64, len(ids))
	for i := range mask {
		mask[i] = 1
	}
	for len(ids) < t.Padding.Strategy.Fixed {
		ids = append(ids, t.Padding.ID)
		mask = append(mask, 0)
	}
	return ids, mask
}
func (s *Store) PrepareGTE(ctx context.Context) error {
	s.gteMu.Lock()
	defer s.gteMu.Unlock()
	if s.gteID != "" && s.retain(ctx, s.gteID) {
		return nil
	}
	info, err := s.Load(ctx, []byte(gteModelURL))
	if err != nil {
		return err
	}
	if s.gteTokenizer != nil {
		s.gteID = info.ID
		return nil
	}
	u, _ := url.Parse(gteTokenizerURL)
	data, err := cachedDownload(ctx, "tokenizer", u, urlID(gteTokenizerURL), 4<<20)
	if err != nil {
		return err
	}
	tokenizer, err := parseTokenizer(data)
	if err != nil {
		return err
	}
	s.gteTokenizer = tokenizer
	s.gteID = info.ID
	return nil
}
func (s *Store) Embed(ctx context.Context, prompt string, meanPool, normalize bool) ([]float32, error) {
	if err := s.PrepareGTE(ctx); err != nil {
		return nil, err
	}
	ctx, finish := beginCPU(ctx)
	defer finish()
	s.gteMu.Lock()
	tokenizer, id := s.gteTokenizer, s.gteID
	s.gteMu.Unlock()
	ids, mask := tokenizer.encode(prompt)
	n := len(ids)
	tensor := func(values []int64) Tensor {
		data := make([]byte, len(values)*8)
		for i, v := range values {
			binary.LittleEndian.PutUint64(data[i*8:], uint64(v))
		}
		return Tensor{Type: "int64", Dims: []int64{1, int64(n)}, Data: data}
	}
	outputs, err := s.Run(ctx, id, map[string]Tensor{"input_ids": tensor(ids), "attention_mask": tensor(mask), "token_type_ids": tensor(make([]int64, n))})
	if err != nil {
		return nil, err
	}
	hidden, ok := outputs["last_hidden_state"]
	if !ok || hidden.Type != "float32" || len(hidden.Dims) != 3 || hidden.Dims[0] != 1 || hidden.Dims[1] != int64(n) || hidden.Dims[2] != 384 {
		return nil, fmt.Errorf("unexpected gte-small output tensor")
	}
	result := make([]float32, len(hidden.Data)/4)
	for i := range result {
		result[i] = math.Float32frombits(binary.LittleEndian.Uint32(hidden.Data[i*4:]))
	}
	if meanPool {
		pooled := make([]float32, 384)
		var count float32
		for token, on := range mask {
			if on == 0 {
				continue
			}
			count++
			for dim := range pooled {
				pooled[dim] += result[token*384+dim]
			}
		}
		for i := range pooled {
			pooled[i] /= count
		}
		result = pooled
	}
	if normalize {
		var sum float32
		for _, v := range result {
			sum += v * v
		}
		length := float32(math.Sqrt(float64(sum)))
		if length != 0 {
			for i := range result {
				result[i] /= length
			}
		}
	}
	return result, nil
}
