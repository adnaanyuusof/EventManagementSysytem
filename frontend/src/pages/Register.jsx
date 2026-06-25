import { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { useAuth } from "../AuthContext";

export default function Register() {
  const [form, setForm] = useState({
    username: "", email: "", password: "", role: "CLIENT", phone: "",
  });
  const [error, setError] = useState("");
  const { register } = useAuth();
  const navigate = useNavigate();

  function update(field) {
    return (e) => setForm({ ...form, [field]: e.target.value });
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    try {
      await register(form);
      navigate("/");
    } catch (err) {
      setError(err.response?.data?.username?.[0] || "Registration failed.");
    }
  }

  return (
    <div className="auth-page">
      <form className="auth-form" onSubmit={handleSubmit}>
        <h2>Create Account</h2>
        {error && <p className="error">{error}</p>}
        <input placeholder="Username" value={form.username} onChange={update("username")} required />
        <input type="email" placeholder="Email" value={form.email} onChange={update("email")} required />
        <input placeholder="Phone" value={form.phone} onChange={update("phone")} />
        <select value={form.role} onChange={update("role")}>
          <option value="CLIENT">Client (Couple / Host)</option>
          <option value="VENDOR">Vendor / Service Provider</option>
          <option value="GUEST">Guest</option>
        </select>
        <input type="password" placeholder="Password" value={form.password} onChange={update("password")} required />
        <button type="submit">Register</button>
        <p>Already have an account? <Link to="/login">Login</Link></p>
      </form>
    </div>
  );
}
