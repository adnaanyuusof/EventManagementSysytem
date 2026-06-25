import { useState } from "react";
import api from "../api";
import PayButton from "./PayButton";

export default function VendorAssignments({ event, user, onChange }) {
  const [form, setForm] = useState({ vendor: "", service_type: "", price: "" });
  const isStaff = user.role === "ADMIN" || user.role === "PLANNER";
  const isClient = user.role === "CLIENT";
  const isVendor = user.role === "VENDOR";

  async function addAssignment(e) {
    e.preventDefault();
    if (!form.vendor || !form.service_type) return;
    await api.post("/vendor-assignments/", { event: event.id, ...form });
    setForm({ vendor: "", service_type: "", price: "" });
    onChange();
  }

  async function approve(a) {
    await api.post(`/vendor-assignments/${a.id}/approve/`);
    onChange();
  }

  async function reject(a) {
    await api.post(`/vendor-assignments/${a.id}/reject/`);
    onChange();
  }

  async function updateOwnStatus(a, status) {
    await api.patch(`/vendor-assignments/${a.id}/`, { status });
    onChange();
  }

  return (
    <div className="section">
      <h2>Vendors</h2>
      <ul className="list">
        {event.vendor_assignments.map((a) => (
          <li key={a.id} className="card">
            <strong>{a.service_type}</strong> — vendor #{a.vendor} — ${a.price} — <span>{a.status}</span>
            {(isStaff || isClient) && a.status === "PROPOSED" && (
              <div className="row">
                <button onClick={() => approve(a)}>Approve</button>
                <button onClick={() => reject(a)}>Reject</button>
              </div>
            )}
            {isVendor && a.vendor === user.id && (
              <select value={a.status} onChange={(e) => updateOwnStatus(a, e.target.value)}>
                <option value="PROPOSED">Proposed</option>
                <option value="APPROVED">Approved</option>
                <option value="COMPLETED">Completed</option>
              </select>
            )}
            {a.invoices?.map((inv) => (
              <div key={inv.id} className="invoice-row">
                Invoice #{inv.id}: ${inv.amount} — {inv.status}
                {inv.status !== "PAID" && (isStaff || isClient) && (
                  <PayButton purpose="INVOICE" invoiceId={inv.id} amount={inv.amount} onPaid={onChange} />
                )}
              </div>
            ))}
          </li>
        ))}
      </ul>

      {isStaff && (
        <form onSubmit={addAssignment} className="row">
          <input placeholder="Vendor user ID" value={form.vendor} onChange={(e) => setForm({ ...form, vendor: e.target.value })} />
          <input placeholder="Service type" value={form.service_type} onChange={(e) => setForm({ ...form, service_type: e.target.value })} />
          <input type="number" placeholder="Price" value={form.price} onChange={(e) => setForm({ ...form, price: e.target.value })} />
          <button type="submit">Assign Vendor</button>
        </form>
      )}
    </div>
  );
}
