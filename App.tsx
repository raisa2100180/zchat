import * as ScreenCapture from 'expo-screen-capture';
import { StatusBar } from 'expo-status-bar';
import { useEffect, useState } from 'react';
import { ActivityIndicator, View } from 'react-native';
import { installSecurePRNG } from './src/crypto/prng';
import { useSession } from './src/state/session';
import { isSetup } from './src/security/vault';
import {
  ChatScreen, ChatsScreen, LockScreen, ProtectScreen, SetupScreen, SettingsScreen, UninstallScreen,
} from './src/ui/screens';
import { c } from './src/ui/theme';

installSecurePRNG();

type Route =
  | { n: 'boot' } | { n: 'setup' } | { n: 'protect' } | { n: 'lock' } | { n: 'chats' }
  | { n: 'chat'; id: string } | { n: 'settings' } | { n: 'uninstall' };

export default function App() {
  const st = useSession();
  const [route, setRoute] = useState<Route>({ n: 'boot' });

  // Block screenshots, screen recording and the recents thumbnail (FLAG_SECURE).
  useEffect(() => { void ScreenCapture.preventScreenCaptureAsync(); }, []);
  useEffect(() => { void isSetup().then((ok) => setRoute({ n: ok ? 'lock' : 'setup' })); }, []);

  useEffect(() => {
    if (!st.unlocked && (route.n === 'chats' || route.n === 'chat' || route.n === 'settings')) setRoute({ n: 'lock' });
    if (st.unlocked && route.n === 'lock') setRoute({ n: 'chats' });
  }, [st.unlocked, route.n]);

  const home: Route = st.unlocked ? { n: 'settings' } : { n: 'lock' };
  let body;
  switch (route.n) {
    case 'boot': body = <View style={{ flex: 1, justifyContent: 'center' }}><ActivityIndicator color={c.accent} /></View>; break;
    case 'setup': body = <SetupScreen onDone={() => setRoute({ n: 'protect' })} />; break;
    case 'protect': body = <ProtectScreen onDone={() => setRoute({ n: 'lock' })} />; break;
    case 'lock': body = <LockScreen onWiped={() => setRoute({ n: 'setup' })} onUninstall={() => setRoute({ n: 'uninstall' })} />; break;
    case 'chats': body = <ChatsScreen onOpen={(id) => setRoute({ n: 'chat', id })} onSettings={() => setRoute({ n: 'settings' })} />; break;
    case 'chat': body = <ChatScreen id={route.id} onBack={() => setRoute({ n: 'chats' })} />; break;
    case 'settings': body = <SettingsScreen onBack={() => setRoute({ n: 'chats' })} onUninstall={() => setRoute({ n: 'uninstall' })} />; break;
    case 'uninstall': body = <UninstallScreen onBack={() => setRoute(home)} onDone={() => setRoute(home)} />; break;
  }
  return <View style={{ flex: 1, backgroundColor: c.bg }}>{body}<StatusBar style="light" /></View>;
}
