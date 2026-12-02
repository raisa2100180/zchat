import { StyleSheet } from 'react-native';

export const c = {
  bg: '#0b0f14', card: '#151b23', line: '#222c38', text: '#e8eef5', dim: '#8a99ab',
  accent: '#3ddc97', danger: '#ff5d6c', bubbleMe: '#1f6f55', bubbleThem: '#1c2430',
};

export const s = StyleSheet.create({
  screen: { flex: 1, backgroundColor: c.bg, padding: 20, paddingTop: 56 },
  h1: { color: c.text, fontSize: 26, fontWeight: '700', marginBottom: 6 },
  p: { color: c.dim, fontSize: 14, marginBottom: 16, lineHeight: 20 },
  label: { color: c.dim, fontSize: 12, marginBottom: 6, marginTop: 12, textTransform: 'uppercase', letterSpacing: 0.6 },
  input: {
    backgroundColor: c.card, color: c.text, borderRadius: 10, padding: 14,
    borderWidth: 1, borderColor: c.line, fontSize: 16,
  },
  btn: { backgroundColor: c.accent, padding: 15, borderRadius: 10, alignItems: 'center', marginTop: 18 },
  btnText: { color: '#04140d', fontWeight: '700', fontSize: 16 },
  btnGhost: { padding: 14, alignItems: 'center', marginTop: 6 },
  ghostText: { color: c.dim, fontSize: 14 },
  err: { color: c.danger, marginTop: 10, fontSize: 14 },
  row: { flexDirection: 'row', alignItems: 'center', paddingVertical: 14, borderBottomWidth: 1, borderBottomColor: c.line },
  name: { color: c.text, fontSize: 17, flex: 1 },
  badge: { backgroundColor: c.accent, borderRadius: 10, paddingHorizontal: 8, paddingVertical: 2 },
  badgeText: { color: '#04140d', fontWeight: '700', fontSize: 12 },
  bubble: { maxWidth: '80%', padding: 10, borderRadius: 14, marginVertical: 3 },
  mono: { color: c.text, fontFamily: 'monospace', fontSize: 12 },
});
