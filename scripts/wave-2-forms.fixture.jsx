import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

const mode = location.pathname.slice(1);
const host = document.querySelector('#fixture');
const shadow = mode.startsWith('shadow-') ? host.attachShadow({ mode: 'open' }) : null;
const root = shadow ? Object.assign(document.createElement('section'), { id: 'login' }) : host;
if (shadow) {
  shadow.append(document.querySelector('style').cloneNode(true), root);
}
const afterAccount = ['late-password', 'replace-before-write', 'div-login', 'shadow-late'].includes(mode);
const deferred = afterAccount || ['deferred', 'frame', 'confirm-field'].includes(mode);
const changing = ['readonly-on-focus', 'type-switch-on-focus'].includes(mode);
const mutations = { account: { input: 0, change: 0 }, password: {} };
const reactChanges = { account: 0, password: 0 };
let submits = 0;
const record = (event) => {
  const { id, dataset } = event.target;
  if (id === 'account') mutations.account[event.type]++;
  if (id === 'password') {
    const version = dataset.version;
    mutations.password[version] ??= { input: 0, change: 0 };
    mutations.password[version][event.type]++;
  }
};
root.addEventListener('input', record);
root.addEventListener('change', record);

function Fixture() {
  const [open, setOpen] = useState(!shadow);
  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(!deferred);
  const [passwordVersion, setPasswordVersion] = useState(0);
  const [formVersion, setFormVersion] = useState(0);
  const [editable, setEditable] = useState(!changing);
  const [showFrame, setShowFrame] = useState(false);
  const focusTimer = useRef(false);
  const region = useRef(null);

  useEffect(() => {
    if (!afterAccount || !account) return;
    const timer = setTimeout(() => {
      if (mode === 'replace-before-write') setPasswordVersion(1);
      setShowPassword(true);
    }, 80);
    return () => clearTimeout(timer);
  }, [account]);

  window.formFixture = {
    mountPassword: () => setShowPassword(true),
    swapForm: () => { setFormVersion(1); setShowPassword(true); },
    changeSubmitTarget: () => {
      region.current.querySelector('button').setAttribute('formtarget', '_blank');
      setShowPassword(true);
    },
    replacePassword: () => { setPassword(''); setPasswordVersion(1); },
    clearPassword: () => setPassword(''),
    mountFrame: () => setShowFrame(true),
    observation: ({ account: expectedAccount, password: expectedPassword }) => {
      const field = root.querySelector('#password');
      return {
        accountEmpty: account === '' && root.querySelector('#account')?.value === '',
        accountAccepted: account === expectedAccount && root.querySelector('#account')?.value === expectedAccount,
        passwordExists: !!field,
        passwordEmpty: !field || !field.value,
        passwordAccepted: !!field && field.value === expectedPassword && password === expectedPassword,
        passwordReady: !!field && field.type === 'password' && !field.readOnly,
        accountInput: mutations.account.input,
        accountChange: mutations.account.change,
        passwordWrites: Object.values(mutations.password).reduce((sum, events) => sum + events.input, 0),
        passwordEvents: structuredClone(mutations.password),
        reactAccount: reactChanges.account,
        reactPassword: reactChanges.password,
        submits,
        formVersion: region.current?.dataset.version,
      };
    },
  };

  if (!open) return <button type="button" onClick={() => setOpen(true)}>Open login</button>;
  const Region = mode.startsWith('div-') ? 'div' : 'form';
  return <>
    <Region key={formVersion} ref={region} aria-label="Synthetic login" data-version={formVersion}
      role={Region === 'div' ? 'form' : undefined}
      onSubmit={event => { event.preventDefault(); submits++; }}>
      <label>Account<input id="account" name="username" autoComplete="username" value={account}
        onChange={event => { reactChanges.account++; setAccount(event.target.value); }} /></label>
      {(showPassword || mode === 'replace-before-write') &&
        <label>{mode === 'confirm-field' ? 'Confirm password' : 'Password'}<input key={passwordVersion} id="password" name="password" data-version={passwordVersion}
          type={mode === 'type-switch-on-focus' && !editable ? 'text' : 'password'}
          autoComplete={mode === 'type-switch-on-focus' && !editable ? undefined : 'current-password'}
          readOnly={mode === 'readonly-on-focus' && !editable || mode === 'replace-before-write' && !showPassword}
          value={password}
          onFocus={() => {
            if (!changing || focusTimer.current) return;
            focusTimer.current = true;
            setTimeout(() => setEditable(true), 80);
          }}
          onChange={event => { reactChanges.password++; setPassword(event.target.value); }} /></label>}
      <button type="submit">Sign in</button>
    </Region>
    {showFrame && <iframe title="Embedded login fixture" src={new URLSearchParams(location.search).get('frame') || '/plain'} />}
  </>;
}

createRoot(root).render(<Fixture />);
