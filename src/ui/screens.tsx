import * as Clipboard from 'expo-clipboard';
import * as LocalAuthentication from 'expo-local-authentication';
import { useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator, Alert, FlatList, KeyboardAvoidingView, Platform,
  ScrollView, Text, TextInput, TouchableOpacity, View,
} from 'react-native';
import { makeCard, parseCard, safetyNumber } from '../crypto/e2e';
import * as session from '../state/session';
import { useSession } from '../state/session';
import { enableGuard, guardStatus, releaseForUninstall, uninstallGuardAvailable } from '../security/uninstallGuard';
import * as vault from '../security/vault';
import { c, s } from './theme';

const Btn = ({ t, onPress, busy, ghost }: { t: string; onPress: () => void; busy?: boolean; ghost?: boolean }) => (
  <TouchableOpacity style={ghost ? s.btnGhost : s.btn} onPress={onPress} disabled={busy}>
    {busy ? <ActivityIndicator color={ghost ? c.dim : '#04140d'} /> : <Text style={ghost ? s.ghostText : s.btnText}>{t}</Text>}
  </TouchableOpacity>
);

const Pw = (p: { value: string; onChange: (v: string) => void; placeholder: string }) => (
  <TextInput
    style={s.input} secureTextEntry value={p.value} onChangeText={p.onChange} placeholder={p.placeholder}
    placeholderTextColor={c.dim} autoCapitalize="none" autoCorrect={false}
    importantForAutofill="no" contextMenuHidden textContentType="none"
  />
);

// ------------------------------------------------------------------ Setup
export function SetupScreen({ onDone }: { onDone: () => void }) {
  const [a, setA] = useState(''); const [a2, setA2] = useState('');
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);

  const go = async () => {
    if (a !== a2) return setErr('Passwords do not match.');
    setBusy(true); setErr('');
    try {
      await vault.setup(a);
      onDone();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <ScrollView style={s.screen} keyboardShouldPersistTaps="handled">
      <Text style={s.h1}>Secure setup</Text>
      <Text style={s.p}>
        Your messages are end-to-end encrypted and stored only on this device, in an encrypted database.
        There is no account and no recovery: forget these passwords and the data is gone.
      </Text>
      <Text style={s.label}>Unlock password</Text>
      <Pw value={a} onChange={setA} placeholder="At least 10 characters" />
      <View style={{ height: 8 }} />
      <Pw value={a2} onChange={setA2} placeholder="Repeat unlock password" />
      {!!err &&<Text style={s.err}>{err}</Text>}
      <Btn t="Create secure vault" onPress={go} busy={busy} />
    </ScrollView>
  );
}

// ------------------------------------------------------------------ Protection (highlighted feature)
function useGuard() {
  const [g, setG] = useState(guardStatus());
  useEffect(() => {
    const t = setInterval(() => setG(guardStatus()), 1500);
    return () => clearInterval(t);
  }, []);
  return { ...g, on: g.adminActive || g.uninstallBlocked };
}

export function ProtectionBanner({ onPress }: { onPress?: () => void }) {
  const g = useGuard();
  return (
    <TouchableOpacity onPress={onPress} activeOpacity={onPress ? 0.7 : 1}
      style={{ backgroundColor: c.card, borderRadius: 12, padding: 14, marginBottom: 14, borderWidth: 1, borderColor: g.on ? c.accent : c.danger }}>
      <Text style={{ color: g.on ? c.accent : c.danger, fontWeight: '700', fontSize: 15 }}>
        {g.on ? '🛡 Uninstall protection ON' : '⚠ Uninstall protection OFF'}
      </Text>
      <Text style={{ color: c.dim, fontSize: 13, marginTop: 4, lineHeight: 18 }}>
        {g.on
          ? 'Nobody can uninstall this app without your uninstall password.'
          : 'Anyone holding this phone can uninstall the app. Tap to turn protection on.'}
      </Text>
    </TouchableOpacity>
  );
}

/** Turning protection on REQUIRES an uninstall password: it is created here, then protection starts. */
function EnableProtection() {
  const [has, setHas] = useState<boolean | null>(null);
  const [p, setP] = useState(''); const [p2, setP2] = useState('');
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  useEffect(() => { void vault.hasUninstallPassword().then(setHas); }, []);
  if (has === null) return null;

  const go = async () => {
    setErr('');
    if (!has) {
      if (p !== p2) return setErr('Passwords do not match.');
      setBusy(true);
      try {
        await vault.setUninstallPassword(p);
        setHas(true);
      } catch (e) {
        setBusy(false);
        return setErr((e as Error).message);
      }
      setP(''); setP2(''); setBusy(false);
    }
    enableGuard();
  };
  return (
    <View>
      {!has && (
        <>
          <Text style={s.label}>Create your uninstall password</Text>
          <Pw value={p} onChange={setP} placeholder="At least 10 characters, different from unlock" />
          <View style={{ height: 8 }} />
          <Pw value={p2} onChange={setP2} placeholder="Repeat uninstall password" />
          <Text style={[s.p, { marginTop: 8 }]}>
            You will need this password to uninstall the app. It cannot be recovered.
          </Text>
        </>
      )}
      {!!err && <Text style={s.err}>{err}</Text>}
      <Btn t={has ? 'Turn on uninstall protection' : 'Set password & turn on protection'} onPress={go} busy={busy} />
    </View>
  );
}

export function ProtectScreen({ onDone }: { onDone: () => void }) {
  const g = useGuard();
  return (
    <ScrollView style={s.screen}>
      <Text style={s.h1}>Protect from uninstall</Text>
      <Text style={s.p}>
        Your messages stay on this phone only. Nothing is stored in the cloud; our relay just passes
        encrypted messages along and forgets them.{'\n\n'}
        Turn this on and nobody can uninstall the app without the uninstall password you just set.
        Removing the protection any other way erases the app's data instead of exposing it.
      </Text>
      <ProtectionBanner />
      {!uninstallGuardAvailable && <Text style={s.err}>Protection needs the Android build of this app.</Text>}
      {!g.on && <EnableProtection />}
      <Btn t={g.on ? 'Continue' : 'Skip for now'} onPress={onDone} ghost={!g.on} />
    </ScrollView>
  );
}

// ------------------------------------------------------------------ Lock
export function LockScreen({ onWiped, onUninstall }: { onWiped: () => void; onUninstall: () => void }) {
  const [pw, setPw] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);

  const go = async () => {
    setBusy(true); setErr('');
    try {
      const key = await vault.unlock(pw);
      if (!key) {
        const left = vault.remainingAttempts(await vault.failedAttempts());
        setErr(`Wrong password. ${left} attempt(s) left before the vault erases itself.`);
      } else {
        const ok = await session.unlockWithKey(key);
        key.fill(0);
        if (!ok) setErr('Could not open the database.');
      }
    } catch (e) {
      if (e instanceof vault.LockedOutError) setErr(`Too many attempts. Try again in ${Math.ceil(e.retryAfterMs / 1000)}s.`);
      else if (e instanceof vault.WipedError) onWiped();
      else setErr('Unlock failed.');
    } finally {
      setPw(''); setBusy(false);
    }
  };
  return (
    <View style={s.screen}>
      <Text style={s.h1}>Locked</Text>
      <Text style={s.p}>No messages are loaded until you unlock. Your data lives only on this device.</Text>
      <ProtectionBanner onPress={onUninstall} />
      <Pw value={pw} onChange={setPw} placeholder="Unlock password" />
      {!!err && <Text style={s.err}>{err}</Text>}
      <Btn t="Unlock" onPress={go} busy={busy} />
      <Btn t="Uninstall…" onPress={onUninstall} ghost />
    </View>
  );
}

// ------------------------------------------------------------------ Chats
export function ChatsScreen({ onOpen, onSettings }: { onOpen: (id: string) => void; onSettings: () => void }) {
  const st = useSession();
  return (
    <View style={s.screen}>
      <View style={{ flexDirection: 'row', alignItems: 'center' }}>
        <Text style={[s.h1, { flex: 1 }]}>Messages</Text>
        <TouchableOpacity onPress={onSettings}><Text style={{ color: c.accent }}>Settings</Text></TouchableOpacity>
        <TouchableOpacity onPress={() => void session.lock()} style={{ marginLeft: 16 }}>
          <Text style={{ color: c.danger }}>Lock</Text>
        </TouchableOpacity>
      </View>
      <ProtectionBanner onPress={onSettings} />
      <Text style={s.p}>Relay: {st.relay}. Only unread counts are shown here, never message text.</Text>
      <FlatList
        data={st.contacts}
        keyExtractor={(x) => x.id}
        ListEmptyComponent={<Text style={s.p}>No contacts yet. Open Settings to share your card and add one.</Text>}
        renderItem={({ item }) => (
          <TouchableOpacity style={s.row} onPress={() => onOpen(item.id)}>
            <Text style={s.name}>{item.name}</Text>
            {item.unread > 0 && <View style={s.badge}><Text style={s.badgeText}>{item.unread}</Text></View>}
          </TouchableOpacity>
        )}
      />
    </View>
  );
}

// ------------------------------------------------------------------ Chat
export function ChatScreen({ id, onBack }: { id: string; onBack: () => void }) {
  const st = useSession();
  const contact = st.contacts.find((x) => x.id === id);
  const msgs = st.chats[id] ?? [];
  const [text, setText] = useState('');
  const list = useRef<FlatList>(null);

  useEffect(() => {
    void session.openChat(id);
    return () => void session.openChat(null);
  }, [id]);

  const send = async () => {
    const body = text.trim();
    if (!body) return;
    setText('');
    try { await session.sendMessage(id, body); } catch (e) { Alert.alert('Not sent', (e as Error).message); }
  };

  const earlier = async () => {
    const auth = await LocalAuthentication.authenticateAsync({ promptMessage: 'Show earlier messages' });
    if (!auth.success) return;
    const n = await session.showEarlier(id);
    if (n === 0) Alert.alert('No earlier messages');
  };

  return (
    <KeyboardAvoidingView style={s.screen} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <TouchableOpacity onPress={onBack}><Text style={{ color: c.accent, marginBottom: 8 }}>‹ Back</Text></TouchableOpacity>
      <Text style={s.h1}>{contact?.name ?? '…'}</Text>
      <FlatList
        ref={list}
        data={msgs}
        keyExtractor={(m) => m.id}
        onContentSizeChange={() => list.current?.scrollToEnd({ animated: false })}
        ListHeaderComponent={
          <TouchableOpacity onPress={earlier} style={{ alignItems: 'center', padding: 10 }}>
            <Text style={{ color: c.dim }}>🔒 Show earlier messages (requires authentication)</Text>
          </TouchableOpacity>
        }
        renderItem={({ item }) => (
          <View style={[s.bubble, { alignSelf: item.outgoing ? 'flex-end' : 'flex-start', backgroundColor: item.outgoing ? c.bubbleMe : c.bubbleThem }]}>
            <Text style={{ color: c.text }}>{item.body}</Text>
            {item.outgoing && item.status === 0 && <Text style={{ color: c.dim, fontSize: 10 }}>sending…</Text>}
          </View>
        )}
      />
      <View style={{ flexDirection: 'row', gap: 8, paddingTop: 8 }}>
        <TextInput
          style={[s.input, { flex: 1 }]} value={text} onChangeText={setText} placeholder="Message"
          placeholderTextColor={c.dim} multiline maxLength={4000}
          autoCorrect={false} importantForAutofill="no" contextMenuHidden
        />
        <TouchableOpacity style={[s.btn, { marginTop: 0, paddingHorizontal: 18, justifyContent: 'center' }]} onPress={send}>
          <Text style={s.btnText}>Send</Text>
        </TouchableOpacity>
      </View>
    </KeyboardAvoidingView>
  );
}

// ------------------------------------------------------------------ Settings
const TTLS: [string, number | null][] = [['Off', null], ['1 hour', 3600_000], ['1 day', 86_400_000], ['7 days', 7 * 86_400_000]];

export function SettingsScreen({ onBack, onUninstall }: { onBack: () => void; onUninstall: () => void }) {
  const st = useSession();
  const [name, setName] = useState(''); const [paste, setPaste] = useState(''); const [msg, setMsg] = useState('');
  const [relayUrl, setRelayUrl] = useState('');
  useEffect(() => { void session.getRelayUrl().then(setRelayUrl); }, []);
  const id = session.myIdentity();
  const guard = useGuard();

  const copyCard = async () => {
    if (!id || !name.trim()) return setMsg('Enter the display name to put on your card first.');
    await Clipboard.setStringAsync(makeCard(id, name.trim()));
    setMsg('Card copied. Clear your clipboard after sharing.');
    setTimeout(() => void Clipboard.setStringAsync(''), 60_000);
  };
  const add = async () => {
    try {
      const card = parseCard(paste);
      await session.addContactFromCard(card);
      const sn = id ? safetyNumber(id.boxPk, Uint8Array.from(atob(card.box), (ch) => ch.charCodeAt(0))) : '';
      setPaste('');
      Alert.alert('Contact added', `Compare this safety number with ${card.name} in person or by phone:\n\n${sn}`);
    } catch (e) { setMsg((e as Error).message); }
  };

  return (
    <ScrollView style={s.screen} keyboardShouldPersistTaps="handled">
      <TouchableOpacity onPress={onBack}><Text style={{ color: c.accent, marginBottom: 8 }}>‹ Back</Text></TouchableOpacity>
      <Text style={s.h1}>Settings</Text>

      <Text style={s.label}>Your contact card</Text>
      <TextInput style={s.input} value={name} onChangeText={setName} placeholder="Display name" placeholderTextColor={c.dim} />
      <Btn t="Copy my card" onPress={copyCard} />
      <Text style={s.label}>Add a contact</Text>
      <TextInput style={s.input} value={paste} onChangeText={setPaste} placeholder="Paste hellogf:… card" placeholderTextColor={c.dim} autoCapitalize="none" />
      <Btn t="Add contact" onPress={add} />
      {!!msg && <Text style={s.err}>{msg}</Text>}

      <Text style={s.label}>Relay server (passes encrypted messages only)</Text>
      <TextInput style={s.input} value={relayUrl} onChangeText={setRelayUrl} placeholder="wss://your-relay.onrender.com"
        placeholderTextColor={c.dim} autoCapitalize="none" autoCorrect={false} />
      <Btn t="Save relay address" onPress={async () => {
        try { await session.setRelayUrl(relayUrl); setMsg('Relay address saved.'); } catch (e) { setMsg((e as Error).message); }
      }} />
      <Text style={s.p}>Status: {st.relay}</Text>

      <Text style={s.label}>Disappearing messages (incoming + outgoing)</Text>
      <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap: 8 }}>
        {TTLS.map(([l, v]) => (
          <TouchableOpacity key={l} onPress={() => void session.setTtl(v)}
            style={{ padding: 10, borderRadius: 8, borderWidth: 1, borderColor: st.ttlMs === v ? c.accent : c.line }}>
            <Text style={{ color: st.ttlMs === v ? c.accent : c.dim }}>{l}</Text>
          </TouchableOpacity>
        ))}
      </View>

      <Text style={s.label}>Uninstall protection</Text>
      <ProtectionBanner />
      <Text style={s.p}>
        {!uninstallGuardAvailable ? 'Native guard unavailable in this build.'
          : guard.uninstallBlocked ? 'Hard-blocked (device owner): uninstall is impossible until you enter the uninstall password.'
          : guard.adminActive ? 'Device admin active. Removing it without the uninstall password erases all data on this phone.'
          : ''}
      </Text>
      {!guard.adminActive && !guard.uninstallBlocked && <EnableProtection />}
      <Btn t="Uninstall app…" onPress={onUninstall} ghost />

      <Text style={s.label}>Contacts</Text>
      {st.contacts.map((ct) => (
        <View key={ct.id} style={s.row}>
          <Text style={s.name}>{ct.name}</Text>
          <TouchableOpacity onPress={() => Alert.alert('Delete contact', 'Deletes this contact and all its messages.', [
            { text: 'Cancel' }, { text: 'Delete', style: 'destructive', onPress: () => void session.removeContact(ct.id) }])}>
            <Text style={{ color: c.danger }}>Delete</Text>
          </TouchableOpacity>
        </View>
      ))}
    </ScrollView>
  );
}

// ------------------------------------------------------------------ Uninstall
export function UninstallScreen({ onBack, onDone }: { onBack: () => void; onDone: () => void }) {
  const [pw, setPw] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr('');
    try {
      if (!(await vault.hasUninstallPassword())) {
        return setErr('Uninstall protection was never turned on, so no password is set. You can uninstall freely.');
      }
      if (!(await vault.verifyUninstallPassword(pw))) return setErr('Wrong uninstall password.');
      releaseForUninstall();
      Alert.alert('Protection removed', 'You can now uninstall hellogf from system settings or the launcher.');
      onDone();
    } catch (e) {
      if (e instanceof vault.LockedOutError) setErr(`Too many attempts. Try again in ${Math.ceil(e.retryAfterMs / 1000)}s.`);
      else setErr('Verification failed.');
    } finally { setPw(''); setBusy(false); }
  };
  return (
    <View style={s.screen}>
      <Text style={s.h1}>Uninstall</Text>
      <Text style={s.p}>Enter the uninstall password to remove protection. Anyone else cannot uninstall this app.</Text>
      <Pw value={pw} onChange={setPw} placeholder="Uninstall password" />
      {!!err && <Text style={s.err}>{err}</Text>}
      <Btn t="Remove protection" onPress={go} busy={busy} />
      <Btn t="Cancel" onPress={onBack} ghost />
    </View>
  );
}
