import { useEffect, useState, useCallback } from 'react';
import { AlertCircle, Eye, EyeOff, Loader2, Lock, ShieldCheck, UserRound } from 'lucide-react';
import type { T } from '../i18n';
import { validNick, type Account } from '../account';
import { loginLauncher, registerLauncher, type LauncherAuthResult } from '../api';

type AuthMode = 'login' | 'register';
type Props = { t: T; onDone: (account: Account) => void; notice?: string };

export default function AuthScreen({ t, onDone, notice }: Props) {
  const [mode, setMode] = useState<AuthMode>('login');
  const [nickname, setNickname] = useState('');
  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showPasswordConfirm, setShowPasswordConfirm] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => { setError(''); }, [mode]);

  const validateNickname = useCallback((n: string) => validNick(n), []);
  const validateNewPassword = useCallback((p: string) => p.length >= 8 && new TextEncoder().encode(p).length <= 72, []);

  const switchMode = useCallback((newMode: AuthMode) => {
    setMode(newMode);
    setError('');
    setNickname('');
    setPassword('');
    setPasswordConfirm('');
  }, []);

  const errorForStatus = (result: LauncherAuthResult): string => {
    switch (result.status) {
      case 'invalid_password':
      case 'not_found':
        return t('authErrorInvalidCredentials');
      case 'already_exists':
        return t('authErrorUserExists');
      case 'invalid_input':
        return mode === 'register' ? t('authErrorWeakPassword') : t('authErrorInvalidCredentials');
      case 'locked':
        return t('authErrorLocked');
      case 'nickname_licensed':
        return t('authErrorLicensed');
      case 'name_check_unavailable':
        return t('authErrorCheckUnavailable');
      default:
        return result.error || t('authErrorServer');
    }
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');

    if (mode === 'login') {
      if (!validateNickname(nickname)) return setError(t('errNick'));
      if (!password) return setError(t('authErrorInvalidCredentials'));
      setBusy(true);
      try {
        const result = await loginLauncher(nickname.trim(), password);
        if (result.status !== 'ok' || !result.username) return setError(errorForStatus(result));
        onDone({ username: result.username });
      } catch (e) {
        console.error('Launcher sign-in failed', e);
        setError(String(e));
      } finally { setBusy(false); }
      return;
    }

    if (!validateNickname(nickname)) return setError(t('errNick'));
    if (!validateNewPassword(password)) return setError(t('authErrorWeakPassword'));
    if (password !== passwordConfirm) return setError(t('errMismatch'));
    setBusy(true);
    try {
      const result = await registerLauncher(nickname.trim(), password);
      if (result.status !== 'registered' || !result.username) return setError(errorForStatus(result));
      onDone({ username: result.username });
    } catch (e) {
      console.error('Launcher registration failed', e);
      setError(String(e));
    } finally { setBusy(false); }
  };

  const passwordInput = (value: string, setValue: (v: string) => void, visible: boolean, setVisible: (v: boolean) => void, confirm = false) => (
    <div className="input-wrapper">
      <Lock size={16} className="input-icon" />
      <input
        className="text-input"
        type={visible ? 'text' : 'password'}
        autoComplete={confirm || mode === 'register' ? 'new-password' : 'current-password'}
        placeholder={confirm ? t('authPasswordConfirmPlaceholder') : t('authPasswordPlaceholder')}
        value={value}
        onChange={e => { setValue(e.target.value); setError(''); }}
      />
      <button type="button" className="icon-button" onClick={() => setVisible(!visible)} aria-label={visible ? 'Hide password' : 'Show password'}>
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );

  return (
    <form className="auth-card" onSubmit={handleSubmit}>
      {notice && <div className="form-error" role="status"><AlertCircle size={14} /> {notice}</div>}
      <div className="auth-icon"><UserRound size={26} /></div>
      <h2>{mode === 'login' ? t('authLogin') : t('authRegister')}</h2>
      <p className="auth-subtitle">{mode === 'login' ? t('authSubtitle') : t('authRegisterSubtitle')}</p>

      <div className="auth-tabs" role="tablist">
        <button type="button" role="tab" className={`auth-tab ${mode === 'login' ? 'active' : ''}`} onClick={() => switchMode('login')} aria-selected={mode === 'login'}>{t('authLogin')}</button>
        <button type="button" role="tab" className={`auth-tab ${mode === 'register' ? 'active' : ''}`} onClick={() => switchMode('register')} aria-selected={mode === 'register'}>{t('authRegister')}</button>
      </div>

      <label>
        {t('authNickname')}
        <div className="input-wrapper">
          <UserRound size={16} className="input-icon" />
          <input
            className="text-input"
            autoFocus
            autoComplete="username"
            placeholder={t('authNicknamePlaceholder')}
            value={nickname}
            maxLength={16}
            onChange={e => { setNickname(e.target.value); setError(''); }}
          />
        </div>
      </label>
      <label>
        {t('authPassword')}
        {passwordInput(password, setPassword, showPassword, setShowPassword)}
      </label>
      {mode === 'register' && <>
        <label>
          {t('authPasswordConfirm')}
          {passwordInput(passwordConfirm, setPasswordConfirm, showPasswordConfirm, setShowPasswordConfirm, true)}
        </label>
        <p className="auth-subtitle">{t('authRegisterNote')}</p>
      </>}

      {error && <div className="form-error" role="alert"><AlertCircle size={14} /> {error}</div>}
      <button className="primary-button" type="submit" disabled={busy}>
        {busy ? <Loader2 size={18} className="spin" /> : mode === 'login' ? t('authSubmitLogin') : t('authSubmitRegister')}
      </button>
      <p className="auth-switch">
        {mode === 'login' ? t('authBackToRegister') : t('authBackToLogin')}
        {' '}
        <button type="button" className="link-button" onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}>
          {mode === 'login' ? t('authRegister') : t('authLogin')}
        </button>
      </p>
      <div className="security-note"><ShieldCheck size={16} /> {t('authStored')}</div>
    </form>
  );
}
