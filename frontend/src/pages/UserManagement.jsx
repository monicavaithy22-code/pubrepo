import { useState, useEffect } from 'react';
import axios from 'axios';
import { getStoredUser } from '../data/secopsData';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

function UserManagement() {
  const user = getStoredUser();
  const isAdmin = user.role === 'admin';
  const [admin, setAdmin] = useState(null);
  const [form, setForm] = useState({
    name: user.name || '',
    email: user.email || '',
    password: '',
    confirmPassword: '',
  });
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const loadAdmin = async () => {
    try {
      const response = await axios.get(`${API_URL}/api/users`);
      const adminUser = Array.isArray(response.data)
        ? response.data.find((account) => account.role === 'admin')
        : null;
      if (adminUser) {
        setAdmin(adminUser);
        setForm((current) => ({
          ...current,
          name: adminUser.name || current.name,
          email: adminUser.email || current.email,
        }));
      }
    } catch (requestError) {
      setError(requestError.response?.data?.detail || 'Unable to load admin profile.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAdmin();
  }, []);

  const handleChange = (field, value) => {
    setForm((current) => ({ ...current, [field]: value }));
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError('');
    setFeedback('');

    if (!admin) {
      setError('Admin profile not found.');
      return;
    }

    if (form.password || form.confirmPassword) {
      if (form.password !== form.confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setLoading(true);

    try {
      const payload = {
        name: form.name,
        email: form.email,
        role: 'admin',
        password: form.password || undefined,
        assigned_systems: [],
      };

      const response = await axios.put(`${API_URL}/api/users/${admin.id}`, payload);
      const updatedAdmin = response.data;
      setAdmin(updatedAdmin);
      setForm((current) => ({
        ...current,
        password: '',
        confirmPassword: '',
      }));
      setFeedback('Admin profile updated successfully.');
      if (updatedAdmin.email === user.email) {
        sessionStorage.setItem('user', JSON.stringify({
          name: updatedAdmin.name,
          email: updatedAdmin.email,
          role: updatedAdmin.role,
          assigned_systems: updatedAdmin.assigned_systems || [],
        }));
      }
    } catch (submissionError) {
      setError(submissionError.response?.data?.detail || submissionError.message || 'Unable to update admin profile.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="page users-page">
      <header className="page-copy">
        <h1>Admin Profile</h1>
        <p>Only the admin profile can be updated here. Change the admin name, email, or password.</p>
      </header>

      {loading ? <div className="inline-note">Loading admin information...</div> : null}
      {error ? <div className="error-message">{error}</div> : null}
      {feedback ? <div className="success-message">{feedback}</div> : null}

      {admin ? (
        <section className="panel user-management-panel">
          <form className="user-form-grid" onSubmit={handleSubmit}>
            <div className="form-group">
              <label>Name</label>
              <input value={form.name} onChange={(event) => handleChange('name', event.target.value)} placeholder="Full name" required />
            </div>

            <div className="form-group">
              <label>Email</label>
              <input type="email" value={form.email} onChange={(event) => handleChange('email', event.target.value)} placeholder="name@company.com" required />
            </div>

            <div className="form-group">
              <label>New Password</label>
              <input
                type="password"
                value={form.password}
                onChange={(event) => handleChange('password', event.target.value)}
                placeholder="Enter new password"
              />
            </div>

            <div className="form-group">
              <label>Confirm Password</label>
              <input
                type="password"
                value={form.confirmPassword}
                onChange={(event) => handleChange('confirmPassword', event.target.value)}
                placeholder="Confirm new password"
              />
            </div>

            <div className="user-form-actions">
              <button type="submit" className="btn-primary user-action-btn" disabled={loading}>
                {loading ? 'Saving...' : 'Save Admin Profile'}
              </button>
            </div>
          </form>
        </section>
      ) : null}
    </div>
  );
}

export default UserManagement;
