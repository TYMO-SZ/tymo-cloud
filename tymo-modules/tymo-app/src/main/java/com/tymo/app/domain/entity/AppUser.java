package com.tymo.app.domain.entity;

import java.io.Serial;
import java.io.Serializable;
import java.time.LocalDateTime;
import com.fasterxml.jackson.annotation.JsonIgnore;

/**
 * TYMO APP用户主表 app_user（C 端用户，与 B 端 sys_user 完全隔离）
 * 字段与 ry_cloud.public.app_user 一一对应
 */
public class AppUser implements Serializable
{
    @Serial
    private static final long serialVersionUID = 1L;

    /** App用户ID */
    private Long userId;

    /** 用户编号（对外展示用，UUID无横杠） */
    private String userNo;

    /** 邮箱登录标识（统一小写，唯一） */
    private String email;

    /** BCrypt密码（Google/Apple-only用户为空）；禁止序列化输出 */
    @JsonIgnore
    private String password;

    /** 昵称 */
    private String nickName;

    /** 头像S3/CloudFront地址 */
    private String avatarUrl;

    /** 性别（0未知 1男 2女） */
    private String gender;

    /** 出生年份（PRD画像初设） */
    private Integer birthYear;

    /** 语言（首发 en-US，测试 zh-CN） */
    private String locale;

    /** 注册来源（EMAIL/GOOGLE/APPLE） */
    private String registerSource;

    /** 账号状态（0正常 1停用） */
    private String status;

    /** 删除标志（0存在 2删除） */
    private String delFlag;

    /** 最近同意的隐私政策版本 */
    private String privacyVersion;

    /** 最近同意隐私政策时间 */
    private LocalDateTime privacyAgreedAt;

    /** 账号注销时间 */
    private LocalDateTime deletedAt;

    /** 最后登录IP */
    private String lastLoginIp;

    /** 最后登录时间 */
    private LocalDateTime lastLoginTime;

    /** 创建者 */
    private String createBy;

    /** 创建时间 */
    private LocalDateTime createTime;

    /** 更新者 */
    private String updateBy;

    /** 更新时间 */
    private LocalDateTime updateTime;

    /** 备注 */
    private String remark;

    /** 密码设置时间（T03 DDL 新增，用于改密/重置判定） */
    private LocalDateTime passwordSetAt;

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

    @JsonIgnore
    public String getPassword()
    {
        return password;
    }

    public void setPassword(String password)
    {
        this.password = password;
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

    public LocalDateTime getPrivacyAgreedAt()
    {
        return privacyAgreedAt;
    }

    public void setPrivacyAgreedAt(LocalDateTime privacyAgreedAt)
    {
        this.privacyAgreedAt = privacyAgreedAt;
    }

    public LocalDateTime getDeletedAt()
    {
        return deletedAt;
    }

    public void setDeletedAt(LocalDateTime deletedAt)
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

    public LocalDateTime getLastLoginTime()
    {
        return lastLoginTime;
    }

    public void setLastLoginTime(LocalDateTime lastLoginTime)
    {
        this.lastLoginTime = lastLoginTime;
    }

    public String getCreateBy()
    {
        return createBy;
    }

    public void setCreateBy(String createBy)
    {
        this.createBy = createBy;
    }

    public LocalDateTime getCreateTime()
    {
        return createTime;
    }

    public void setCreateTime(LocalDateTime createTime)
    {
        this.createTime = createTime;
    }

    public String getUpdateBy()
    {
        return updateBy;
    }

    public void setUpdateBy(String updateBy)
    {
        this.updateBy = updateBy;
    }

    public LocalDateTime getUpdateTime()
    {
        return updateTime;
    }

    public void setUpdateTime(LocalDateTime updateTime)
    {
        this.updateTime = updateTime;
    }

    public String getRemark()
    {
        return remark;
    }

    public void setRemark(String remark)
    {
        this.remark = remark;
    }

    public LocalDateTime getPasswordSetAt()
    {
        return passwordSetAt;
    }

    public void setPasswordSetAt(LocalDateTime passwordSetAt)
    {
        this.passwordSetAt = passwordSetAt;
    }

    @Override
    public String toString()
    {
        return "AppUser{" +
                "userId=" + userId +
                ", userNo='" + userNo + '\'' +
                ", email='" + email + '\'' +
                ", status='" + status + '\'' +
                ", delFlag='" + delFlag + '\'' +
                ", registerSource='" + registerSource + '\'' +
                ", privacyVersion='" + privacyVersion + '\'' +
                ", lastLoginTime=" + lastLoginTime +
                '}';
    }
}
