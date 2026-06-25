import { useState } from "react";
import api from "../api";

const PROVIDERS = ["ZAAD", "EDAHAB", "DAHABSHIIL"];

export default function PayButton({ purpose, invoiceId, eventId, amount, onPaid }) {
  const [open, setOpen] = useState(false);
  const [provider, setProvider] = useState("ZAAD");
  const [phone, setPhone] = useState("");
  const [result, setResult] = useState(null);

  async function pay(e) {
    e.preventDefault();
    const { data } = await api.post("/payments/initiate/", {
      purpose, invoice: invoiceId, event: eventId, provider, phone_number: phone, amount,
    });
    setResult(data);
    if (data.status === "SUCCESS") onPaid?.();
  }

  if (!open) return <button onClick={() => setOpen(true)}>Pay</button>;

  return (
    <form onSubmit={pay} className="pay-form">
      <select value={provider} onChange={(e) => setProvider(e.target.value)}>
        {PROVIDERS.map((p) => <option key={p} value={p}>{p}</option>)}
      </select>
      <input placeholder="Phone number" value={phone} onChange={(e) => setPhone(e.target.value)} required />
      <button type="submit">Confirm Pay ${amount}</button>
      {result && <p>{result.status === "SUCCESS" ? `Paid! Txn ${result.provider_transaction_id}` : "Payment failed."}</p>}
    </form>
  );
}
