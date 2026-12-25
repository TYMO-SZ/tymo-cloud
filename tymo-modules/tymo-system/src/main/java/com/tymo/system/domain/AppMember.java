package com.tymo.system.domain;

import java.util.Date;
import com.fasterxml.jackson.annotation.JsonFormat;
import com.tymo.common.core.annotation.Excel;
import com.tymo.common.core.web.domain.BaseEntity;

/**
 * C 端 App 会员（app_user）管理视图实体。
 * <p>
 * 仅用于后台只读查询与状态启停，不涉及 C 端密码、令牌等敏感凭据。
 *
 * @author tymo
 */
public class AppMember extends BaseEntity
{
    private static final long serialVersionUID = 1L;

    /** App 用户 ID */
    @Excel(name = "会员ID", cellType = Excel.ColumnType.NUMERIC)
    private Long userId;

    /** 对外展示用户编号 */
    @Excel(name = "用户编号")
    private String userNo;

    /** 邮箱登录标识 */
    @Excel(name = "邮箱")
    private String email;

    /** 昵称 */
    @Excel(name = "昵称")
    private String nickName;

    /** 头像地址 */
    private String avatarUrl;

    /** 性别（0未知 1男 2女） */
    @Excel(name = "性别", readConverterExp = "0=未知,1=男,2=女")
    private String gender;

    /** 出生年份 */
    private Integer birthYear;

    /** 语言 */
    private String locale;

    /** 注册来源（EMAIL/GOOGLE/APPLE） */
    @Excel(name = "注册来源")
    private String registerSource;

    /** 账号状态（0正常 1停用） */
    @Excel(name = "状态", readConverterExp = "0=正常,1=停用")
    private String status;

    /** 删除标志（0存在 2删除） */
    private String delFlag;

    /** 最近同意的隐私政策版本 */
    private String privacyVersion;

    /** 最近同意隐私政策时间 */
    @JsonFormat(pattern = "yyyy-MM-dd HH:mm:ss")
    private Date privacyAgreedAt;

    /** 账号注销时间 */
    @JsonFormat(pattern = "yyyy-MM-dd HH:mm:ss")
    private Date deletedAt;

    /** 最后登录 IP */
    private String lastLoginIp;

    /** 最后登录时间 */
    @JsonFormat(pattern = "yyyy-MM-dd HH:mm:ss")
    private Date lastLoginTime;

    public Long getUserId()
    {
        return userId;
    }

    public void setUserId(Long userId)
    {
        this.userId = userId;
    }

    public String getUserNo()
    {
        return userNo;
    }

    public void setUserNo(String userNo)
    {
        this.userNo = userNo;
    }

    public String getEmail()
    {
        return email;
    }

    public void setEmail(String email)
    {
        this.email = email;
    }

    public String getNickName()
    {
        return nickName;
    }

    public void setNickName(String nickName)
    {
        this.nickName = nickName;
    }

    public String getAvatarUrl()
    {
        return avatarUrl;
    }

    public void setAvatarUrl(String avatarUrl)
    {
        this.avatarUrl = avatarUrl;
    }

    public String getGender()
    {
        return gender;
    }

    public void setGender(String gender)
    {
        this.gender = gender;
    }

    public Integer getBirthYear()
    {
        return birthYear;
    }

    public void setBirthYear(Integer birthYear)
    {
        this.birthYear = birthYear;
    }

    public String getLocale()
    {
        return locale;
    }

    public void setLocale(String locale)
    {
        this.locale = locale;
    }

    public String getRegisterSource()
    {
        return registerSource;
    }

    public void setRegisterSource(String registerSource)
    {
        this.registerSource = registerSource;
    }

    public String getStatus()
    {
        return status;
    }

    public void setStatus(String status)
    {
        this.status = status;
    }

    public String getDelFlag()
    {
        return delFlag;
    }

    public void setDelFlag(String delFlag)
    {
        this.delFlag = delFlag;
    }

    public String getPrivacyVersion()
    {
        return privacyVersion;
    }

    public void setPrivacyVersion(String privacyVersion)
    {
        this.privacyVersion = privacyVersion;
    }

    public Date getPrivacyAgreedAt()
    {
        return privacyAgreedAt;
    }

    public void setPrivacyAgreedAt(Date privacyAgreedAt)
    {
        this.privacyAgreedAt = privacyAgreedAt;
    }

    public Date getDeletedAt()
    {
        return deletedAt;
    }

    public void setDeletedAt(Date deletedAt)
    {
        this.deletedAt = deletedAt;
    }

    public String getLastLoginIp()
    {
        return lastLoginIp;
    }

    public void setLastLoginIp(String lastLoginIp)
    {
        this.lastLoginIp = lastLoginIp;
    }

    public Date getLastLoginTime()
    {
        return lastLoginTime;
    }

    public void setLastLoginTime(Date lastLoginTime)
    {
        this.lastLoginTime = lastLoginTime;
    }
}
