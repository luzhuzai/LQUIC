package moqt

import "fmt"

const (
	TokenDelete   uint64 = 0
	TokenRegister uint64 = 1
	TokenUseAlias uint64 = 2
	TokenUseValue uint64 = 3
)

// AuthorizationToken is the draft-22 compressed token structure.
type AuthorizationToken struct {
	AliasType uint64
	Alias     uint64
	TokenType uint64
	Value     []byte
}

func (t AuthorizationToken) MarshalBinary() ([]byte, error) {
	b, err := appendVarint(nil, t.AliasType)
	if err != nil {
		return nil, err
	}
	switch t.AliasType {
	case TokenDelete, TokenUseAlias:
		return appendVarint(b, t.Alias)
	case TokenRegister:
		b, err = appendVarint(b, t.Alias)
		if err != nil {
			return nil, err
		}
		b, err = appendVarint(b, t.TokenType)
		if err != nil {
			return nil, err
		}
		return append(b, t.Value...), nil
	case TokenUseValue:
		b, err = appendVarint(b, t.TokenType)
		if err != nil {
			return nil, err
		}
		return append(b, t.Value...), nil
	default:
		return nil, fmt.Errorf("%w: invalid token alias type", ErrProtocol)
	}
}

func ParseAuthorizationToken(src []byte) (AuthorizationToken, error) {
	off := 0
	kind, err := readVarint(src, &off)
	if err != nil {
		return AuthorizationToken{}, err
	}
	t := AuthorizationToken{AliasType: kind}
	switch kind {
	case TokenDelete, TokenUseAlias:
		t.Alias, err = readVarint(src, &off)
	case TokenRegister:
		t.Alias, err = readVarint(src, &off)
		if err == nil {
			t.TokenType, err = readVarint(src, &off)
		}
		if err == nil {
			t.Value = append([]byte(nil), src[off:]...)
			off = len(src)
		}
	case TokenUseValue:
		t.TokenType, err = readVarint(src, &off)
		if err == nil {
			t.Value = append([]byte(nil), src[off:]...)
			off = len(src)
		}
	default:
		return AuthorizationToken{}, fmt.Errorf("%w: invalid token alias type", ErrProtocol)
	}
	if err != nil {
		return AuthorizationToken{}, err
	}
	if off != len(src) {
		return AuthorizationToken{}, ErrProtocol
	}
	return t, nil
}
