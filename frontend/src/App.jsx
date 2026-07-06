import { Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import Login from './pages/Login';
import ForgotPassword from './pages/ForgotPassword';
import Systems from './pages/Systems';
import Software from './pages/Software';
import Ports from './pages/Ports';
import Reports from './pages/Reports';
import UserManagement from './pages/UserManagement';
import Vulnerabilities from './pages/Vulnerabilities';
import './App.css';

function PrivateRoute({ children }) {
  const token = sessionStorage.getItem('token');
  return token ? children : <Navigate to="/login" />;
}

function AdminRoute({ children }) {
  const token = sessionStorage.getItem('token');
  const rawUser = sessionStorage.getItem('user');

  if (!token) {
    return <Navigate to="/login" />;
  }

  try {
    const user = rawUser ? JSON.parse(rawUser) : null;
    return user?.role === 'admin' ? children : <Navigate to="/dashboard" />;
  } catch {
    return <Navigate to="/dashboard" />;
  }
}

function App() {
  return (
    <Routes>
      {/* Public routes */}
      <Route path="/login" element={<Login />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      
      {/* Protected routes */}
      <Route path="/" element={<Navigate to="/login" />} />
      <Route path="/dashboard" element={
        <PrivateRoute><Layout><Dashboard /></Layout></PrivateRoute>
      } />
      <Route path="/systems" element={
        <PrivateRoute><Layout><Systems /></Layout></PrivateRoute>
      } />
      <Route path="/systems/:hostname" element={
        <PrivateRoute><Layout><Systems /></Layout></PrivateRoute>
      } />
      <Route path="/software" element={
        <PrivateRoute><Layout><Software /></Layout></PrivateRoute>
      } />
      <Route path="/ports" element={
        <PrivateRoute><Layout><Ports /></Layout></PrivateRoute>
      } />
      <Route path="/reports" element={
        <PrivateRoute><Layout><Reports /></Layout></PrivateRoute>
      } />
      <Route path="/vulnerabilities" element={
        <PrivateRoute><Layout><Vulnerabilities /></Layout></PrivateRoute>
      } />
      <Route path="/users" element={
        <AdminRoute><Layout><UserManagement /></Layout></AdminRoute>
      } />
    </Routes>
  );
}

export default App;
