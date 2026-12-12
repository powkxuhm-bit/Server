// ============================================================================
// БЕЗОПАСНЫЙ КЛИЕНТ СОЦСЕТИ (app.js) — РАБОТАЕТ НА GITHUB PAGES + SUPABASE
// ============================================================================
// ВАЖНО ПО БЕЗОПАСНОСТИ:
// 1. В этот файл вставляется ТОЛЬКО публичный ключ (anon / publishable key).
// 2. Секретный ключ (service_role) НИКОГДА не вставляется в фронтенд-код!
// 3. При входе сервер Supabase выдаёт каждому пользователю личный JWT-токен,
//    который хранится в sessionStorage (очищается при закрытии вкладки) и
//    проверяется на сервере через Row Level Security (RLS).
// ============================================================================

const SUPABASE_URL = "ВСТАВЬ_СЮДА_PROJECT_URL"; // например: https://xxxx.supabase.co
const SUPABASE_ANON_KEY = "ВСТАВЬ_СЮДА_ANON_PUBLIC_KEY";

class SecureSocialClient {
  constructor(url, anonKey) {
    this.url = url.replace(/\/$/, '');
    this.anonKey = anonKey;
    // Храним токен сессии только в памяти вкладки (sessionStorage), чтобы снизить риск утечки
    this.session = JSON.parse(sessionStorage.getItem('sb_secure_session') || 'null');
  }

  getHeaders(useUserToken = true) {
    const token = (useUserToken && this.session?.access_token)
      ? this.session.access_token
      : this.anonKey;

    return {
      'apikey': this.anonKey,
      'Authorization': `Bearer ${token}`,
      'Content-Type': 'application/json'
    };
  }

  // Регистрация нового пользователя (сервер сам генерирует личный JWT-токен)
  async signUp(email, password, username) {
    const res = await fetch(`${this.url}/auth/v1/signup`, {
      method: 'POST',
      headers: this.getHeaders(false),
      body: JSON.stringify({
        email,
        password,
        data: { username }
      })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.msg || data.error_description || 'Ошибка регистрации');
    if (data.access_token) {
      this._saveSession(data);
    }
    return data;
  }

  // Вход пользователя и получение свежего индивидуального токена
  async signIn(email, password) {
    const res = await fetch(`${this.url}/auth/v1/token?grant_type=password`, {
      method: 'POST',
      headers: this.getHeaders(false),
      body: JSON.stringify({ email, password })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.msg || data.error_description || 'Неверный логин или пароль');
    this._saveSession(data);
    return data;
  }

  // Выход и уничтожение токена
  async signOut() {
    if (this.session?.access_token) {
      await fetch(`${this.url}/auth/v1/logout`, {
        method: 'POST',
        headers: this.getHeaders(true)
      }).catch(() => {});
    }
    this.session = null;
    sessionStorage.removeItem('sb_secure_session');
  }

  _saveSession(data) {
    this.session = {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      user: data.user
    };
    sessionStorage.setItem('sb_secure_session', JSON.stringify(this.session));
  }

  // Генерация уникального криптографического ID (nonce) для защиты от дублей запроса
  generateRequestNonce() {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
  }

  // Получение общей ленты постов
  async getPosts() {
    const res = await fetch(`${this.url}/rest/v1/posts?select=*&order=created_at.desc`, {
      headers: this.getHeaders(true)
    });
    if (!res.ok) throw new Error('Не удалось загрузить посты');
    return await res.json();
  }

  // Создание поста (подписано личным JWT-токеном пользователя + защита от дублей)
  async createPost(text, imgUrl = '') {
    if (!this.session?.access_token) throw new Error('Нужно войти в аккаунт');
    const username = this.session.user?.user_metadata?.username || this.session.user?.email?.split('@')[0] || 'Участник';
    const requestToken = this.generateRequestNonce();

    const res = await fetch(`${this.url}/rest/v1/posts`, {
      method: 'POST',
      headers: {
        ...this.getHeaders(true),
        'Prefer': 'return=representation'
      },
      body: JSON.stringify({
        user_id: this.session.user.id,
        author: username,
        text: text.trim(),
        img: imgUrl.trim(),
        request_token: requestToken
      })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Ошибка публикации поста');
    return data;
  }

  // Безопасный лайк: 1 пользователь = 1 лайк на пост (проверяется базой по JWT-токену)
  async toggleLike(postId) {
    if (!this.session?.access_token) throw new Error('Нужно войти в аккаунт');
    const userId = this.session.user.id;
    const requestToken = this.generateRequestNonce();

    // Проверяем, ставил ли уже этот пользователь лайк этому посту
    const checkRes = await fetch(
      `${this.url}/rest/v1/post_likes?post_id=eq.${postId}&user_id=eq.${userId}&select=id`,
      { headers: this.getHeaders(true) }
    );
    const existing = await checkRes.json();

    if (existing.length > 0) {
      // Убираем лайк
      await fetch(`${this.url}/rest/v1/post_likes?post_id=eq.${postId}&user_id=eq.${userId}`, {
        method: 'DELETE',
        headers: this.getHeaders(true)
      });
      return { liked: false };
    } else {
      // Ставим лайк с уникальным токеном действия
      const addRes = await fetch(`${this.url}/rest/v1/post_likes`, {
        method: 'POST',
        headers: this.getHeaders(true),
        body: JSON.stringify({
          post_id: postId,
          user_id: userId,
          action_token: requestToken
        })
      });
      if (!addRes.ok) throw new Error('Не удалось поставить лайк');
      return { liked: true };
    }
  }

  // Получить количество лайков для постов
  async getLikesMap() {
    const res = await fetch(`${this.url}/rest/v1/post_likes?select=post_id,user_id`, {
      headers: this.getHeaders(true)
    });
    if (!res.ok) return {};
    const rows = await res.json();
    const map = {};
    const myId = this.session?.user?.id;
    for (const r of rows) {
      if (!map[r.post_id]) map[r.post_id] = { count: 0, likedByMe: false };
      map[r.post_id].count++;
      if (myId && r.user_id === myId) map[r.post_id].likedByMe = true;
    }
    return map;
  }
}

window.SocialAPI = new SecureSocialClient(SUPABASE_URL, SUPABASE_ANON_KEY);
