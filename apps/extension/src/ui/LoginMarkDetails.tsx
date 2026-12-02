import { markRoles, type FieldMark, type MarkAnchor, type MarkRole, type PortableLoginMark } from '../login-marks';

const roleLabels: Record<MarkRole, string> = { username: '账号框', password: '密码框', otp: '验证码框' };
const fieldTypes: Record<string, string> = {
  text: '文本', email: '电子邮件', tel: '电话', search: '搜索', url: '网址', password: '密码', number: '数字',
};

function describeAnchor({ id, name }: MarkAnchor) {
  return [id && `ID「${id}」`, name && `名称「${name}」`].filter(Boolean).join(' · ');
}

function describeField(field: FieldMark | undefined) {
  if (!field) return '未标记';
  return `${describeAnchor(field)} · ${fieldTypes[field.type] ?? field.type}`;
}

export function loginMarkDetails(mark: PortableLoginMark) {
  return [
    ['网站来源', mark.origin],
    ['所属表单', describeAnchor(mark.form) || '无独立表单标识'],
    ...markRoles.map(role => [roleLabels[role], describeField(mark.fields[role])] as const),
  ] as const;
}

export function LoginMarkDetails({ mark }: { mark: PortableLoginMark }) {
  return <dl className="mark-details">
    {loginMarkDetails(mark).slice(1).map(([label, value]) => <div key={label}>
      <dt>{label}</dt><dd>{value}</dd>
    </div>)}
  </dl>;
}
