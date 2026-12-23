import { Router } from 'express';
import { z } from 'zod';
import { requireApproved, requireAuth } from '../../middleware/auth.js';
import { validateBody } from '../../middleware/validate.js';
import { getSupabaseAdmin } from '../../lib/supabase.js';
import { BadRequestError, ForbiddenError } from '../../lib/errors.js';

export const businessRouter = Router();

// Every business route enforces JWT + approved active status + strict business_id isolation
businessRouter.use(requireAuth, requireApproved);

function requireBizId(req: { auth?: { businessId: string | null } }): string {
  const id = req.auth?.businessId;
  if (!id) throw new ForbiddenError('No business profile is associated with this account.');
  return id;
}

// 1. Dashboard Summary (live DB figures + server-side P&L)
businessRouter.get('/dashboard', async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const today = new Date().toISOString().slice(0, 10);
    const startDate = String(req.query.startDate ?? '2020-01-01');
    const endDate = String(req.query.endDate ?? today);
    const admin = getSupabaseAdmin();

    const [
      { data: pnl, error: pnlErr },
      { data: accounts },
      { data: products },
      { data: customers },
      { data: vendors },
      { data: investments },
      { data: purchases },
      { data: recentTxns },
    ] = await Promise.all([
      admin.rpc('rpc_compute_pnl', { p_business_id: bizId, p_start_date: startDate, p_end_date: endDate }),
      admin.from('bank_accounts').select('account_type, current_balance').eq('business_id', bizId),
      admin.from('products').select('current_stock, average_unit_cost, min_stock').eq('business_id', bizId),
      admin.from('customers').select('current_receivable').eq('business_id', bizId),
      admin.from('vendors').select('current_payable').eq('business_id', bizId),
      admin.from('investments').select('classification, kind, amount').eq('business_id', bizId),
      admin.from('purchases').select('total_amount, payment_status').eq('business_id', bizId).gte('purchase_date', startDate).lte('purchase_date', endDate),
      admin.from('financial_transactions').select('*').eq('business_id', bizId).order('occurred_at', { ascending: false }).limit(8),
    ]);
    if (pnlErr) throw pnlErr;

    const cashBalance = (accounts ?? []).filter((a) => a.account_type === 'cash').reduce((s, a) => s + Number(a.current_balance), 0);
    const bankBalance = (accounts ?? []).filter((a) => a.account_type !== 'cash').reduce((s, a) => s + Number(a.current_balance), 0);
    const stockValue = (products ?? []).reduce((s, p) => s + Number(p.current_stock) * Number(p.average_unit_cost), 0);
    const lowStockCount = (products ?? []).filter((p) => Number(p.current_stock) > 0 && Number(p.current_stock) <= Number(p.min_stock)).length;
    const outOfStockCount = (products ?? []).filter((p) => Number(p.current_stock) <= 0).length;
    const receivables = (customers ?? []).reduce((s, c) => s + Math.max(0, Number(c.current_receivable)), 0);
    const payables = (vendors ?? []).reduce((s, v) => s + Math.max(0, Number(v.current_payable)), 0);
    const totalInvestment = (investments ?? []).filter((i) => i.classification === 'equity').reduce((s, i) => s + Number(i.amount), 0);
    const totalPurchases = (purchases ?? []).filter((p) => p.payment_status !== 'cancelled').reduce((s, p) => s + Number(p.total_amount), 0);

    res.json({
      success: true,
      data: {
        pnl,
        cashBalance: Number(cashBalance.toFixed(2)),
        bankBalance: Number(bankBalance.toFixed(2)),
        totalInvestment: Number(totalInvestment.toFixed(2)),
        totalPurchases: Number(totalPurchases.toFixed(2)),
        totalProducts: (products ?? []).length,
        stockValue: Number(stockValue.toFixed(2)),
        lowStockCount,
        outOfStockCount,
        customerReceivables: Number(receivables.toFixed(2)),
        vendorPayables: Number(payables.toFixed(2)),
        recentTransactions: recentTxns ?? [],
      },
    });
  } catch (err) {
    next(err);
  }
});

// 2. Atomic Sales
const saleSchema = z.object({
  customerId: z.string().uuid(),
  saleDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  isGstInvoice: z.boolean().default(true),
  items: z.array(z.object({
    product_id: z.string().uuid(),
    quantity: z.number().positive(),
    unit_price: z.number().nonnegative(),
    discount: z.number().nonnegative().default(0),
    gst_rate: z.number().min(0).max(100).default(0),
  })).min(1),
  otherCharges: z.number().nonnegative().default(0),
  paidAmount: z.number().nonnegative().default(0),
  accountId: z.string().uuid().nullable().optional(),
  paymentMode: z.enum(['cash', 'bank', 'upi', 'other']).default('bank'),
  notes: z.string().max(500).optional(),
});

businessRouter.get('/sales', async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const { data, error } = await getSupabaseAdmin()
      .from('sales')
      .select('*, customers(name, gst_number, phone), sale_items(*)')
      .eq('business_id', bizId)
      .order('sale_date', { ascending: false });
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

businessRouter.post('/sales', validateBody(saleSchema), async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const b = req.body as z.infer<typeof saleSchema>;
    const { data, error } = await getSupabaseAdmin().rpc('rpc_record_sale', {
      p_business_id: bizId,
      p_customer_id: b.customerId,
      p_sale_date: b.saleDate ?? new Date().toISOString().slice(0, 10),
      p_is_gst_invoice: b.isGstInvoice,
      p_items: b.items,
      p_other_charges: b.otherCharges,
      p_paid_amount: b.paidAmount,
      p_account_id: b.accountId ?? null,
      p_payment_mode: b.paymentMode,
      p_notes: b.notes ?? null,
      p_actor_id: req.auth!.userId,
    });
    if (error) throw new BadRequestError(error.message);
    res.status(201).json({ success: true, data: { saleId: data } });
  } catch (err) {
    next(err);
  }
});

// 3. Atomic Purchases
const purchaseSchema = z.object({
  vendorId: z.string().uuid(),
  invoiceNumber: z.string().trim().min(1).max(80),
  purchaseDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  items: z.array(z.object({
    product_id: z.string().uuid(),
    quantity: z.number().positive(),
    unit_price: z.number().nonnegative(),
    discount: z.number().nonnegative().default(0),
    gst_rate: z.number().min(0).max(100).default(0),
  })).min(1),
  otherCharges: z.number().nonnegative().default(0),
  paidAmount: z.number().nonnegative().default(0),
  accountId: z.string().uuid().nullable().optional(),
  paymentMode: z.enum(['cash', 'bank', 'upi', 'other']).default('bank'),
  billPath: z.string().max(300).optional(),
  notes: z.string().max(500).optional(),
});

businessRouter.get('/purchases', async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const { data, error } = await getSupabaseAdmin()
      .from('purchases')
      .select('*, vendors(name, company, gst_number), purchase_items(*)')
      .eq('business_id', bizId)
      .order('purchase_date', { ascending: false });
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

businessRouter.post('/purchases', validateBody(purchaseSchema), async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const b = req.body as z.infer<typeof purchaseSchema>;
    const { data, error } = await getSupabaseAdmin().rpc('rpc_record_purchase', {
      p_business_id: bizId,
      p_vendor_id: b.vendorId,
      p_invoice_number: b.invoiceNumber,
      p_purchase_date: b.purchaseDate ?? new Date().toISOString().slice(0, 10),
      p_items: b.items,
      p_other_charges: b.otherCharges,
      p_paid_amount: b.paidAmount,
      p_account_id: b.accountId ?? null,
      p_payment_mode: b.paymentMode,
      p_bill_path: b.billPath ?? null,
      p_notes: b.notes ?? null,
      p_actor_id: req.auth!.userId,
    });
    if (error) throw new BadRequestError(error.message);
    res.status(201).json({ success: true, data: { purchaseId: data } });
  } catch (err) {
    next(err);
  }
});

// 4. Expenses, Investments, Payments, Transfers, Stock Adjustments, Salary
const expenseSchema = z.object({
  accountId: z.string().uuid(),
  category: z.enum([
    'Rent', 'Electricity', 'Labour', 'Salary', 'Transportation',
    'Marketing', 'Packaging', 'Maintenance', 'Internet', 'Miscellaneous',
  ]),
  description: z.string().trim().min(1).max(300),
  amount: z.number().positive(),
  expenseDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  paidTo: z.string().trim().max(150).optional(),
  receiptPath: z.string().max(300).optional(),
  notes: z.string().max(400).optional(),
});

businessRouter.post('/expenses', validateBody(expenseSchema), async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const b = req.body as z.infer<typeof expenseSchema>;
    const { data, error } = await getSupabaseAdmin().rpc('rpc_record_expense', {
      p_business_id: bizId,
      p_account_id: b.accountId,
      p_category: b.category,
      p_description: b.description,
      p_amount: b.amount,
      p_expense_date: b.expenseDate ?? new Date().toISOString().slice(0, 10),
      p_paid_to: b.paidTo ?? null,
      p_receipt_path: b.receiptPath ?? null,
      p_notes: b.notes ?? null,
      p_actor_id: req.auth!.userId,
    });
    if (error) throw new BadRequestError(error.message);
    res.status(201).json({ success: true, data: { expenseId: data } });
  } catch (err) {
    next(err);
  }
});

const transferSchema = z.object({
  fromAccountId: z.string().uuid(),
  toAccountId: z.string().uuid(),
  amount: z.number().positive(),
  description: z.string().trim().max(250).optional(),
});

businessRouter.post('/accounts/transfer', validateBody(transferSchema), async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const b = req.body as z.infer<typeof transferSchema>;
    const { error } = await getSupabaseAdmin().rpc('rpc_record_account_transfer', {
      p_business_id: bizId,
      p_from_account_id: b.fromAccountId,
      p_to_account_id: b.toAccountId,
      p_amount: b.amount,
      p_description: b.description ?? null,
      p_actor_id: req.auth!.userId,
    });
    if (error) throw new BadRequestError(error.message);
    res.json({ success: true });
  } catch (err) {
    next(err);
  }
});

// 5. Private Storage Signed URL helper
const ALLOWED_BUCKETS = [
  'business-logos',
  'purchase-invoices',
  'sales-invoices',
  'expense-receipts',
  'investment-proofs',
  'business-documents',
] as const;

const signedUrlSchema = z.object({
  bucket: z.enum(ALLOWED_BUCKETS),
  path: z.string().trim().min(3).max(400),
});

businessRouter.post('/documents/signed-url', validateBody(signedUrlSchema), async (req, res, next) => {
  try {
    const bizId = requireBizId(req);
    const { bucket, path } = req.body as z.infer<typeof signedUrlSchema>;
    // Enforce strict business_id folder prefix isolation
    if (!path.startsWith(`${bizId}/`)) {
      throw new ForbiddenError('Access to documents outside your business is denied.');
    }
    const { data, error } = await getSupabaseAdmin().storage.from(bucket).createSignedUrl(path, 300);
    if (error || !data) throw new BadRequestError(error?.message ?? 'Could not generate signed URL.');
    res.json({ success: true, data: { signedUrl: data.signedUrl, expiresInSeconds: 300 } });
  } catch (err) {
    next(err);
  }
});

// 6. User Notifications
businessRouter.get('/notifications', async (req, res, next) => {
  try {
    const { data, error } = await getSupabaseAdmin()
      .from('user_notifications')
      .select('*')
      .eq('user_id', req.auth!.userId)
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

businessRouter.post('/notifications/:id/read', async (req, res, next) => {
  try {
    await getSupabaseAdmin()
      .from('user_notifications')
      .update({ is_read: true, read_at: new Date().toISOString() })
      .eq('id', req.params.id)
      .eq('user_id', req.auth!.userId);
    res.json({ success: true });
  } catch (err) {
    next(err);
  }
});
